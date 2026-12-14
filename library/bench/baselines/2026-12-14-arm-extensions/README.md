# ARM X.509 extension decoding

Compared with `029bf59`, the dedicated ARM TLS 1.3 engine now decodes
the extension list in one ARM call per certificate. The baseline
already moved the outer certificate template to ARM. This change
covers the next layer, including the OID and value boundaries,
critical flags and optional fields. wolfSSL still identifies each
OID, interprets the extension value and applies certificate policy.

## Full TLS 1.3 connections

Mean cold-open time fell in all 16 matched launch pairs. Both
issuer types improved on each board. Times in milliseconds below
compare the baseline with the candidate.

| Workload | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 131.75 → 127.25 (−3.42%) | 138.25 → 131.50 (−4.88%) |
| Warm full | 66.75 → 65.25 (−2.25%) | 64.50 → 60.75 (−5.81%) |
| Resumed control | 41.75 → 41.50 | 42.00 → 40.75 |
| Cold full, P-256 issuer only | 128.50 → 123.50 | 135.50 → 129.00 |
| Cold full, RSA-2048 issuer only | 135.00 → 131.00 | 141.00 → 134.00 |

Cold median time held at 130 ms on E2 and fell from 140 to 130 ms
on TX. Resumed medians stayed at 40 ms. The small differences on the
resumed control illustrate the timing variation.

Each combined mean covers 40 opens per build and board, 20 per issuer. The [paired runner](../2026-12-14-arm-trust/paired.py)
used four launch pairs per issuer type on each board, alternating
build order. Each of the 32 launches ran five cold, warm and resumed
cycles for 480 timed opens. Both fixtures used the Full ARM library,
eight trust anchors, a P-256 leaf, P-256 key exchange and
`TLS_AES_256_GCM_SHA384`. The issuers used P-256 and RSA-2048.
Each build received the same fixtures within a comparison.

The [client](../../release.c) times the session open after TCP connects
to the local server. The clock stops when the handshake completes.
The encrypted request and reply are checked separately. Cold opens
include loading the engine and importing trust after a purge. Warm
opens perform a full handshake with a reusable context. Ticket
resumption skips parsing certificates and provides a control.
The runner validates the image digests and guest results against the
server's cipher, group, signature scheme, ClientHello count and
resumption sequence.

Seven launches detected other cp-uarm processes at startup.
Removing a whole pair whenever either launch saw another emulator
left five pairs on E2 and seven on TX. In this [subset](quiet-pairs.csv),
cold means fell by 3.35% and 4.95%, respectively. The subset has
unequal issuer weights and the launch check only samples host load
at one point.

cp-uarm ran with a 100 MIPS ceiling. The guest timer advances in 10 ms
ticks. Fractions of a tick describe averages. These measurements do
not establish performance on physical XScale devices.

[Open samples](samples.csv) · [Issuer breakdown, means, medians and p90](comparison.csv)

## Trust setup with 32 roots

The [profiling probe](../2026-12-11-arm-pem/trust.py) used a separate
18,296-byte P-256 trust bundle and `TLS_AES_128_GCM_SHA256`.
The table shows mean milliseconds for 20 cold opens per build on
each board. There were two launches per build and board, with no
other emulator detected at any launch. The clock placement,
instrumentation and cipher differ from the eight-root experiment.

| Phase | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: |
| X.509 decoding | 85.0 → 70.5 | 83.5 → 71.0 |
| Trust setup including decoding | 124.5 → 107.0 | 122.5 → 109.0 |
| Full handshake including trust setup | 197.5 → 181.5 | 196.5 → 180.0 |
| Engine load | 20.0 → 20.0 | 23.5 → 22.5 |
| **Load plus handshake** | **217.5 → 201.5 (−7.36%)** | **220.0 → 202.5 (−7.95%)** |

Median load plus handshake fell from 220 to 200 ms on both boards.
Mean trust setup fell by 14.1% on E2 and 11.0% on TX. Each of the
80 cold samples converted, decoded and stored exactly 32 anchors.
The remaining 160 opens reused a context or parsed trust. All eight
sessions passed regression checks for owned trust, bad CA and hostname,
cache purge, cancellation, slot isolation and TLS 1.2 full and resumed
connections.

[Trust profile samples](trust-profile.csv) · [Run digests and fixture information](trust-checks.json)

## Linked decoder checks

The [Unicorn probe](count-decode.py) compares the linked 68K `ParseCert`
and matching native image. The same guest and native instruction counts
were observed with both CPU models. Guest counts include the bridge,
excluding Palm trap internals, PACE translation and signature verification.
ARM counts include native dispatch. These are separate instruction sets.
The leaf cases use the same parser harness as the roots to isolate
decoding. The connection tests exercise actual server authentication.

| Input | 68K instructions | ARM instructions |
| --- | ---: | ---: |
| Eight P-256 roots | 93,240 → 74,464 | 50,696 → 62,512 |
| RSA-2048 and seven P-256 roots | 94,666 → 75,888 | 50,675 → 62,572 |
| 32 P-256 roots | 372,762 → 297,658 | 202,784 → 250,048 |
| RSA-4096 and seven P-256 roots | 94,746 → 75,968 | 50,675 → 62,572 |
| One P-384 root | 12,336 → 9,989 | 8,188 → 9,665 |
| P-256-issued leaf | 17,062 → 12,645 | 10,451 → 12,400 |
| RSA-issued leaf | 17,341 → 12,924 | 10,449 → 12,484 |

On each model, 57 roots used 57 new native calls for 171 extensions.
Each leaf used one call for six extensions. The leaf comparisons checked
the decoded object and all owned bytes, including linked subject
alternative names, at alignments 0 through 3 with successful and
forced-failure extension calls.

On PXA255 the two builds agreed on 7,474 altered or truncated inputs
(4,999 rejected and 2,475 parsed), 110 additional extension cases
(70 rejected and 40 parsed), and 20 forced extension-call failures.
The checks compare parser status and, for successful parses, decoded
data and owned bytes. Parsing a modified input does not establish trust.
The tests include duplicate and unknown critical extensions, later
errors after an unknown critical OID, reordered key identifiers,
malformed lengths, the 12-entry limit and fallback for 13 entries.
The host and three ARM-model oracles add 171 extension-list cases
and retain the 440 outer template cases.

[Linked root instruction counts](linked.csv) · [Build digests](images.csv)

## Scope and size

The shared ARM image grew by 608 bytes to 57,276. The Full, Modern
and TLS13 ARM packages each grew by 1,136 bytes. The largest 68K
engine bank in those packages is 64,569 bytes. Browser gained the
same 608 native bytes but does not use the new bridge. All resources
of the three standalone 68K builds stayed identical. The table of up
to 12 extension descriptors fits in the existing template allocation.
See [ARM architecture](../../../ARM.md) for the lifetime and fallback rules.

## Reproduction

Build `029bf59` and the candidate with `make check` and
`make -C library profiles`. Save their `library/build/palm` directories
separately and set `old` and `new` to the saved paths. Use Python 3.12
with TLS 1.3 and set `uc` to a Python interpreter with Unicorn 2.1.4.
Put the Palm toolchain on PATH and export `CP_UARM`, `E2_SESSION` and
`TX_SESSION`. Run from the candidate checkout with no other emulator
active. Keep the work directory private because it contains generated
keys, emulator session images and guest backups.

```sh
make -C library test-arm ARM_TEST_PYTHON="$uc"
study=library/bench/baselines/2026-12-14-arm-extensions
profile="$study/../2026-12-11-arm-pem/trust.py"
paired="$study/../2026-12-14-arm-trust/paired.py"
work="$(mktemp -d)"
python3 -B "$profile" "$work/trust" prepare "$old/PalmTLSArm.prc"
python3 -B "$profile" "$work/trust" baseline "$old/PalmTLSArm.prc"
python3 -B "$profile" "$work/trust" candidate "$new/PalmTLSArm.prc"
python3 -B "$profile" "$work/trust" check
python3 -B "$paired" --baseline "$old/PalmTLSArm.prc" \
  --candidate "$new/PalmTLSArm.prc" --emulator "$CP_UARM" \
  --e2 "$E2_SESSION" --tx "$TX_SESSION" --output "$work/pair"
"$uc" -B "$study/count-decode.py" "$old" "$new" \
  "$(command -v m68k-none-elf-nm)" "$work/pair/p256/fixture/trust.pem" \
  "$work/pair/mixed/fixture/trust.pem" "$work/trust/fixture/trust.pem" \
  --leaf "$work/pair/p256/fixture/server.der" --leaf "$work/pair/mixed/fixture/server.der"
```

Add `--check` to the paired command to revalidate saved runs. For the
full linked comparison, insert the RSA-4096 bundle and P-384 root from
the [earlier X.509 study](../2026-12-11-arm-x509/decode-checks.json)
before the leaf options. Newly generated certificate lengths can
change instruction counts and the number of truncations tested.
