# Native X.509 template decoding on Palm OS 5

The Full ARM library at `d007405` is the baseline. The candidate moves
the outer certificate scan into one native ARM call per trust anchor or
peer certificate in the dedicated TLS 1.3 engine. The 68K side keeps
wolfSSL's value checks, OID lookup, extension processing and certificate
verification. Unavailable ARM acceleration and unsupported encodings
take the original parser path.

## Full TLS 1.3 opens with eight roots

Mean times in milliseconds compare the baseline with the candidate.
Each board used both issuer types in equal proportions.

| Workload | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 138.25 → 132.50 (−4.16%) | 145.00 → 142.00 (−2.07%) |
| Warm full | 67.25 → 66.00 | 65.50 → 64.25 |
| Resumed | 42.50 → 41.50 | 42.25 → 41.75 |
| Cold full, P-256 issuer only | 137.00 → 129.50 | 144.00 → 137.00 |
| Cold full, RSA-2048 issuer only | 139.50 → 135.50 | 146.00 → 147.00 |

The cold mean fell in all eight E2 launch pairs and seven of eight TX
pairs. The warm results are close to the variation seen on the resumed
control. The resumed median held at 40 ms on each board.

These are 480 uninstrumented TLS 1.3 opens in 32 fresh cp-uarm sessions.
Each board used four matched launch pairs per issuer type. Each session
ran five cycles of cold full, warm full and resumed opens, giving 40
observations per board, build and case. The order within each pair
alternated. All cycles used a P-256 key share, a P-256 leaf and
`TLS_AES_256_GCM_SHA384`. The issuer used P-256 or RSA-2048. Both
builds used the same client code and certificates within a fixture.

The [client](../../release.c) starts the clock after connecting TCP to
a local server and stops it when the TLS handshake completes. It checks
an encrypted request and response separately. Each cold open follows
a purge and includes engine loading and trust import. The warm full
handshake reuses the context without offering a ticket. A resumed
handshake uses a ticket and skips certificates. The paired runner checks
the device, library, native image, session and benchmark digests. The
guest results and server log must agree on the full/resumed sequence,
with one ClientHello and the expected group, cipher and signature scheme.

Another emulator was running at 14 of the 32 launches. Seven pairs had
no other emulator at either start. For these pairs the cold mean fell
from 137.5 to 132.5 ms on E2 and 141.3 to 135.3 ms on TX. This subset
has fewer RSA than P-256 observations on TX. A low-priority build also
shared the host during part of the study. Launch checks cannot capture
all host activity.

The third TX pair with an RSA issuer went from 146 to 160 ms, with five
and four other emulators at launch. The other three paired means fell by
4, 4 and 2 ms. The main results retain every launch.

A [separate TX repeat](tx-mixed-comparison.csv) generated a fresh
RSA-2048 issuer fixture and ran four more pairs (120 opens), excluded
from the main table. The cold mean was 146.5 → 147.0 ms. Two pairs
improved and two slowed down. Six of the eight launches saw other
emulators. The only pair starting without them went from 144 to 140 ms.
The evidence for this issuer on TX is inconclusive.
[Repeat samples](tx-mixed-samples.csv)

The emulators ran with a 100 MIPS ceiling and a 100 Hz guest clock.
Fractional milliseconds are averages of whole 10 ms ticks. Repeated
opens within one launch share state. The measurements describe these
emulator workloads and cannot predict the timings of stock hardware.

[Open samples](samples.csv) · [Means, medians and p90](comparison.csv) ·
[Pairs with no other emulator at launch](quiet-pairs.csv)

## Isolating trust setup with 32 roots

The separate instrumented test used a single 18,304-byte P-256 trust
bundle and `TLS_AES_128_GCM_SHA256`. Each build ran twice per board,
with no other cp-uarm at launch. Each mean below covers 20 cold opens
per build and board, split evenly between the two context-reuse policies.
All times are in milliseconds. The first three rows overlap.

| Phase | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: |
| X.509 decoding | 97.5 → 82.5 | 100.0 → 83.0 |
| Trust setup including decoding | 139.0 → 122.0 | 139.5 → 122.0 |
| Full handshake including trust setup | 214.5 → 195.5 | 213.5 → 199.0 |
| Engine load | 20.0 → 20.0 | 22.0 → 22.0 |
| Load plus full handshake | 234.5 → 215.5 | 235.5 → 221.0 |

Mean trust time fell by 12.2% on E2 and 12.5% on TX. Both repeats
on each board showed a reduction. Every cold sample converted, decoded
and stored exactly 32 anchors. The other 160 opens reused a context or
parsed trust. All eight sessions passed the six regression checks for
owned trust, hostname and CA errors, purge, cancellation, slot isolation
and TLS 1.2 full and resumed connections. The profiling probe uses
different instrumentation and a different cipher from the release
probe, so compare the builds within each experiment.

[Trust profile samples](trust-profile.csv) · [Run digests](trust-checks.json)

## Linked certificate parser

The [Unicorn probe](count-decode.py) ran the linked Palm TLS 1.3
`ParseCert` and its matching native image on PXA255 and PXA270.
The instruction counts were identical across the models. Guest counts
include the bridge and exclude Palm trap internals and PACE translation.
They cover parsing before signature verification. ARM counts include
dispatch. Each root makes one additional native call. The two columns
measure different instruction sets and should be interpreted separately.

| Bundle in CSV order | 68K instructions | ARM instructions |
| --- | ---: | ---: |
| Eight P-256 roots | 114,400 → 93,240 | 32,832 → 50,696 |
| RSA-2048 and seven P-256 roots | 115,768 → 94,666 | 32,832 → 50,675 |
| 32 P-256 roots | 457,402 → 372,762 | 131,328 → 202,784 |
| RSA-4096 and seven P-256 roots | 115,848 → 94,746 | 32,832 → 50,675 |
| One P-384 root with a long name | 14,981 → 12,336 | 5,955 → 8,188 |

The candidate used the new command for all 57 unmodified roots per
model. On the PXA255 model the linked parsers agreed on all 7,472
additional controls, including every truncation of the first root in
each bundle. They rejected 5,000 inputs and parsed 2,472. For successful
parses the probe compared the complete decoded object and owned bytes
after normalizing heap addresses. A successful parse does not establish
trust. The probe also covers expired and future dates, failed allocation,
input alignment, disabled acceleration and forced native failure.

The host and extracted-image oracles cover 440 additional layout cases.
They include missing optional fields, choice handling, nonzero initial
offsets, trailing bytes, length boundaries, malformed nesting and invalid
request ranges. The native command only returns field positions and
lengths. wolfSSL remains responsible for the trailing-data policy.

[Instruction counts](linked.csv) · [Package sizes and digests](images.csv)

## Footprint and scope

The shared ARM image grew 1,208 bytes to 56,668. Full, Modern and TLS13
ARM packages each grew 1,868 bytes including their 68K bridge and
parser changes. Their largest code bank is 64,485 bytes. Browser uses
the same native image but keeps its existing parser, so only its ARM
resource changed. All three standalone 68K packages kept identical
resources. PRC headers can vary with build time.

## Reproduction

Run `make check` and `make -C library profiles` at the baseline and
the candidate. Save each `library/build/palm` tree separately. Set
`old` and `new` to the saved directories. From the candidate root use
Python 3.12 with TLS 1.3 and set `uc` to a Python interpreter with
Unicorn 2.1.4. Put the Palm toolchain on PATH and export `CP_UARM`,
`E2_SESSION` and `TX_SESSION`. Keep generated keys, emulator sessions
and guest backups in a private directory. Run the 32-root study alone.

```sh
make -C library test-arm ARM_TEST_PYTHON="$uc"
study=library/bench/baselines/2026-12-14-arm-trust
runner="$study/../2026-12-11-arm-pem/trust.py"
work="$(mktemp -d)"
python3 -B "$runner" "$work/trust" prepare "$old/PalmTLSArm.prc"
python3 -B "$runner" "$work/trust" baseline "$old/PalmTLSArm.prc"
python3 -B "$runner" "$work/trust" candidate "$new/PalmTLSArm.prc"
python3 -B "$runner" "$work/trust" check
python3 -B "$study/paired.py" --baseline "$old/PalmTLSArm.prc" \
  --candidate "$new/PalmTLSArm.prc" --emulator "$CP_UARM" \
  --e2 "$E2_SESSION" --tx "$TX_SESSION" --output "$work/pair"
"$uc" -B "$study/count-decode.py" "$old" "$new" \
  "$(command -v m68k-none-elf-nm)" "$work/pair/p256/fixture/trust.pem" \
  "$work/pair/mixed/fixture/trust.pem" "$work/trust/fixture/trust.pem"
```

Add `--check` to the paired command to revalidate existing runs.
To repeat the TX-only comparison, use a new output directory and add
`--fixture mixed --board tx` to the paired command.
For the two extra linked parser inputs, append the RSA-4096 bundle
and P-384 root from the [earlier X.509 study](../2026-12-11-arm-x509/decode-checks.json).
New certificates can change the DER lengths and instruction totals.
