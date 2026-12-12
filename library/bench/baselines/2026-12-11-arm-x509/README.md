# ARM X.509 certificate decoding

The dedicated ARM TLS 1.3 engine now spends **31 ms less on cold
trust setup** with 32 P-256 roots on each emulator. The comparison
uses the Full ARM library from `d893a61`, which already includes
the [PEM optimization](../2026-12-11-arm-pem).

All timings come from cp-uarm with initialized Tungsten E2 and Palm TX
sessions at 100 MIPS. The Palm timer advances in 10 ms ticks. Fractional
milliseconds reflect averages across opens. The results do not predict
exact timings on physical devices.

## Cold setup with 32 roots

Each cell compares 20 cold opens per build. Both runs on each board used
the same 18,300-byte trust bundle, P-256 ECDHE and
`TLS_AES_128_GCM_SHA256`. The timings for each build come from fresh
sessions. The application and native resource were identical.

| Mean time (ms) | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| X.509 decoding | 126.5 → 99.5 (−21.3%) | 133.0 → 102.5 (−22.9%) |
| Trust setup including decoding | 170.5 → 139.5 (−18.2%) | 171.0 → 140.0 (−18.1%) |
| Handshake including trust setup | 255.5 → 226.5 | 256.0 → 224.5 |
| Engine load | 31.5 → 31.0 | 33.5 → 33.5 |

The median trust time fell from 170 to 140 ms on both boards.
All 80 cold opens converted, decoded and stored exactly 32 anchors.
The other 160 opens reused either the parsed bundle or the entire
context. All eight sessions passed the six regression checks.
[Samples](trust-profile.csv) · [Run checks](trust-checks.json)

## Eight-root TLS 1.3 opens

The unprofiled Full ARM client timed each open from TCP connect through
handshake completion, including engine load. Application I/O and close
followed the timer. Each cell covers 60 opens per build, with three
sessions of five samples per chain. The four issuer and server key pairs
were RSA-2048 and P-256, RSA-4096 and P-256, two RSA-2048 keys, and
two P-256 keys. All used P-256 ECDHE and `TLS_AES_256_GCM_SHA384`.

| Mean time (ms) | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 184.00 → 174.00 (−5.43%) | 188.50 → 179.17 (−4.95%) |
| Warm full | 82.33 → 81.67 | 81.50 → 79.17 |
| Resumed | 57.33 → 57.17 | 56.00 → 56.67 |

Cold means fell by 8.67 to 10.67 ms across the eight combinations of
board and chain. Seven cold medians fell by one tick. The E2 RSA-2048
server median held at 180 ms. Pooling all chains on each board, warm
and resumed medians stayed at 80 and 60 ms. For the RSA-4096 issuer
on the TX the resumed median rose from 50 to 60 ms and the mean rose
by 2 ms. The measurements show no consistent gain on resumption.

We rechecked all 360 baseline opens from the [PEM study](../2026-12-11-arm-pem)
against the original guest databases and server logs, then ran 360
opens with the new library and the same four clients. Together the
runs recorded 360 ECDSA signatures, 120 RSA-PSS signatures and 240
resumptions.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Run checks](handshake-metadata.json)

A separate profile with the RSA-2048 issuer, P-256 server and
AES-128-GCM covered ten cold, ten warm and ten resumed opens per
board and build. Mean cold trust setup fell from 42 to 36 ms on the E2
and from 45 to 39 ms on the TX. All six regression checks passed,
including hostname and bad CA handling and full and resumed TLS 1.2
connections. On each board Full ARM rejected a one-bit change to the
issuer signature on a warm connection and accepted the restored
certificate on retry. Browser completed ten full and five resumed
opens per board with the RSA-2048 server.
[Profile](mixed-profile.csv) · [Profile checks](mixed-checks.json) ·
[Browser and signature checks](smoke-checks.json)

## Where the time went

On a P-256 root, wolfSSL's template loop and length helper accounted
for 10,319 of 18,426 guest instructions before the change. Of the 46
lengths read by that loop, 44 used the short form. The following
measurements add one optimization at a time for all 32 P-256 roots.

| Cumulative changes | Guest instructions | Saved in this step |
| --- | ---: | ---: |
| Baseline | 590,600 | |
| Inline short ASN.1 lengths | 555,784 | 34,816 |
| Hash certificate IDs in one ARM call | 513,274 | 42,510 |
| Reuse the parsed named-curve public key | 461,178 | 52,096 |
| Skip comparing an already copied name digest | 457,402 | 3,776 |

The largest saving comes from avoiding a second parse of
SubjectPublicKeyInfo. The complete X.509 template already validates
both sequences, the algorithm and curve OIDs, and the BIT STRING.
The shortcut requires an EC key, a named curve, a representable
signed endpoint and the exact encoded key extent. The certificate
still owns its public key copy. Other key types and parameter formats
continue through `GetCertKey`. Signature, date and hostname checks
still run.

The short length path checks both the length byte and the content
against the enclosing item. Long forms go through `GetLength_ex`.
The SHA-256 bridge prepares up to eight blocks in the existing request
and returns a digest only after a successful native call. For short
names and key IDs this saves a temporary hash context and copies.
The longer P-384 test name also saves a native call.

[Staged counts](decode-stages.csv) · [Build details and controls](decode-checks.json)

## Linked parser checks

The [Unicorn probe](count-decode.py) runs the linked TLS 1.3 engine
and its native image. Both CPU models produced the following totals.
Guest counts include the 68K bridge. They exclude PACE translation,
the internals of Palm traps and allocation, and subsequent signature
verification. ARM instructions are counted separately.

| Fixture | Guest instructions | ARM instructions | Native calls |
| --- | ---: | ---: | ---: |
| RSA-2048 and seven P-256 roots | 147,177 → 115,768 | 34,624 → 34,624 | 16 → 16 |
| RSA-4096 and seven P-256 roots | 147,257 → 115,848 | 34,624 → 34,624 | 16 → 16 |
| 32 P-256 roots | 590,600 → 457,402 | 138,496 → 138,496 | 64 → 64 |
| P-384 root with a longer name | 19,159 → 14,981 | 6,492 → 6,275 | 3 → 2 |

Both builds agreed on all 6,304 additional PXA255 parser controls.
They rejected 4,136 inputs, including every truncation, and parsed
2,168 structurally valid variants. Parsing alone does not authenticate
a certificate. For successes the probe compares the full decoded
object and all owned bytes after normalizing heap addresses. It also
checks expired and future dates, allocation failures, unaligned input,
native failure and disabled acceleration.
[Instruction counts](decode-instructions.csv)

Full ARM grew 584 bytes to 707,899 bytes. Modern and TLS13 each grew
584 bytes. The native image stayed byte-identical at 52,956 bytes.
In Browser and the older ARM protocol engines, only the order of two
SHA-256 self-test constants and their references changed. All standalone
68K package resources matched the baseline.

## Reproduction

Build `d893a61` and the candidate with `make bootstrap`, `make check`
and `make -C library profiles` in each checkout. For each build, copy
`library/build/palm/PalmTLSArm.prc`, `armc0001.bin` and
`arm/library-tls13.elf` into a single directory. Set `old` and `new`
to the two directories. From the candidate root use the Palm toolchain,
Python 3.12 with TLS 1.3, Unicorn and the initialized Palm sessions.
Export `CP_UARM`, `E2_SESSION` and `TX_SESSION`. Keep session images,
generated keys and guest backups private.

```sh
make -C library test-arm
study=library/bench/baselines/2026-12-11-arm-x509
runner="$study/../2026-12-11-arm-pem/trust.py"
work="$(mktemp -d)"
python3 -B "$runner" "$work/trust" prepare "$old/PalmTLSArm.prc"
python3 -B "$runner" "$work/trust" baseline "$old/PalmTLSArm.prc"
python3 -B "$runner" "$work/trust" candidate "$new/PalmTLSArm.prc"
python3 -B "$runner" "$work/trust" check
python3 -B "$study/count-decode.py" "$old" "$new" \
  "$(command -v m68k-none-elf-nm)" "$work/trust/fixture/trust.pem"
```

The probe accepts one or more PEM paths. For the full table, supply
the two mixed bundles, the 32-root bundle, then the P-384 test bundle
described in [decode-checks.json](decode-checks.json). Regenerating
certificates can change their encoded lengths and instruction counts.

Use the [four-fixture procedure](../2026-12-10-arm-import/README.md#reproduction)
with `('mixed4096', 3, '0403')` so each fixture runs three times per board
and build. Use [bind-release-image.py](../../bind-release-image.py)
for the client. Run the [separate profile](../../README.md#full-and-resumed-tls-13-handshakes)
with the mixed RSA-2048/P-256 fixture and AES-128-GCM. Repeat the
[issuer signature check](../2026-12-11-arm-rsa-cert-cache/README.md#reproduction)
with Full ARM and the RSA-2048 server test with Browser.
