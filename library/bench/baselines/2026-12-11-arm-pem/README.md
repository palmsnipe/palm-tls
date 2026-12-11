# Faster ARM import of public CA certificates

The dedicated TLS 1.3 engine spends less time converting trusted
certificates from PEM to DER on the first connection. With 32 roots,
mean trust setup fell **15.8% on the Tungsten E2 and 16.4% on the
Palm TX** compared with `3c9f771`. Warm opens and resumptions reused
parsed roots or the entire context.

All times are guest milliseconds in cp-uarm at a fixed 100 MIPS.
The guest clock advances in 10 ms ticks. The tables report means
over multiple connections. Physical hardware can give different results.

## Cold startup with 32 trust anchors

Each cell covers 20 cold full TLS 1.3 handshakes per build with
P-256 ECDHE and `TLS_AES_128_GCM_SHA256`. The same 18,300-byte PEM
bundle contained 32 distinct P-256 roots. Engine loading was timed
separately from the handshake. Trust setup includes PEM conversion,
certificate decoding, storage and other trust work.

| Mean time (ms) | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| PEM to DER | 49.5 → 14.5 | 49.0 → 16.0 |
| Certificate decoding | 131.0 → 131.0 | 133.0 → 129.5 |
| Storage | 17.0 → 16.0 | 17.0 → 16.5 |
| Total trust setup | 203.0 → 171.0 | 207.5 → 173.5 |
| Full handshake | 292.5 → 255.0 | 292.5 → 258.5 |
| Engine load | 34.0 → 32.0 | 33.0 → 33.0 |

PEM conversion took 70.7% less time on the E2 and 67.3% less on the
TX. Certificate decoding remains the largest cost. Across eight sessions,
all 80 cold opens converted, decoded and stored each root exactly once.
The other 160 opens split evenly between a parsed bundle lookup and
context reuse. Neither group repeated the imports.
[Samples](trust-profile.csv) · [Run checks](trust-checks.json) · [Runner](trust.py)

## Eight-anchor TLS 1.3 connections

The unprofiled Full ARM client measured from TCP connection through
handshake completion, including engine load on cold opens. Application
I/O and close followed the timer. Each cell compares 60 opens per
build, across four certificate chains.

| Mean time (ms) | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 194.50 → 184.00 (−5.40%) | 198.33 → 188.50 (−4.96%) |
| Warm full | 82.67 → 82.33 | 82.00 → 81.50 |
| Resumed | 56.00 → 57.33 | 56.67 → 56.00 |

Cold means and medians improved for every chain on both boards.
Pooled warm and resumed medians stayed at 80 and 60 ms on each
board. The resumed mean moved in opposite directions, with no
consistent change in latency.

Each board ran three sessions per fixture and build. Sessions included
five opens of each kind using P-256 ECDHE and `TLS_AES_256_GCM_SHA384`.
Issuer/server keys were RSA-2048/P-256, RSA-4096/P-256, RSA-2048/RSA-2048
and P-256/P-256. The 360 [baseline opens](../2026-12-11-arm-p256-window)
were rechecked against the original Palm databases and server logs.
The 360 candidate opens used fresh copies of the same sessions.
All 720 opens used one ClientHello each. Server logs confirmed 360
ECDSA signatures, 120 RSA-PSS signatures and 240 resumptions.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Run checks](handshake-metadata.json)

The separate RSA-2048/P-256 profile used AES-128-GCM and ten cold,
ten warm and ten resumed opens per board and build. Mean cold trust
setup fell from 52 to 42 ms on the E2 and from 55 to 45 ms on the TX.
All six regression checks passed, including hostname and bad CA tests
and TLS 1.2 full and resumed handshakes. Each board also ran ten full
and five resumed Browser opens. Full ARM rejected a one-bit change
to the issuer signature and accepted the restored certificate.
[Profile](mixed-profile.csv) · [Profile checks](mixed-checks.json) ·
[Browser and signature checks](smoke-checks.json)

## How it works

The 68K code previously looked for the footer one byte at a time under
PACE. For public CA input of at least 64 bytes, ARM command 22 checks
aligned four-byte words for a hyphen or NUL, then finds the exact
offset in byte order. It reads only within the given span. wolfSSL
checks the full marker and records the consumed length. A short span,
disabled ARM support or an out-of-range return keeps the original
bounded search. Command 16 uses a 256-byte lookup table for public
Base64 quartets and returns control before irregular input or padding.
The private key decoder and certificate validation rules are unchanged.

The [linked probe](count-pem.py) ran the TLS 1.3 `PemToDer` code and
the matching native resource in Unicorn. Both XScale models gave
identical totals for each bundle.

| Anchors | 68K guest instructions | ARM instructions | Native calls |
| --- | ---: | ---: | ---: |
| 8 | 65,662 → 14,867 | 71,847 → 70,099 | 8 → 16 |
| 32 | 236,737 → 56,525 | 254,728 → 249,857 | 32 → 64 |

The extra call per root moved most of the scan out of PACE. Faster
Base64 decoding offset its native instruction cost. The counts exclude
translation, trap and allocator internals and subsequent certificate
verification. With acceleration disabled the 68K path took 19 extra
instructions per root. The probe checked DER bytes, consumed lengths,
buffer bounds, a failed scan, truncated and malformed input, embedded
NULs and recovery of the next certificate after an invalid body.
[Counts](instructions.csv) · [Inputs and controls](pem-checks.json)

The shared native resource grew 328 bytes to 52,956 bytes. Full ARM
grew 484 bytes to 707,315 bytes. Modern grew 488 bytes and TLS13 grew
484. Browser carries the larger native image but its guest engine is
unchanged. All standalone 68K package resources matched the baseline.

## Reproduction

Build `3c9f771` and the candidate in turn with `make bootstrap`,
`make check` and `make -C library profiles`. Save each build's
`library/build/palm/PalmTLSArm.prc`, `armc0001.bin` and
`arm/library-tls13.elf` together in a separate directory, with the
ELF at the top level. Set `old` and `new` to those directories.
Run from the candidate root with the Palm toolchain, Python 3.12,
OpenSSL with TLS 1.3 and Unicorn installed. Set `CP_UARM`, `E2_SESSION`
and `TX_SESSION` to the emulator and initialized session paths.
Keep keys, session copies and guest backups private.

```sh
make -C library test-arm
study=library/bench/baselines/2026-12-11-arm-pem
work="$(mktemp -d)"
python3 -B "$study/trust.py" "$work/trust" prepare "$old/PalmTLSArm.prc"
python3 -B "$study/trust.py" "$work/trust" baseline "$old/PalmTLSArm.prc"
python3 -B "$study/trust.py" "$work/trust" candidate "$new/PalmTLSArm.prc"
python3 -B "$study/trust.py" "$work/trust" check
python3 -B "$study/count-pem.py" "$old" "$new" \
  "$work/trust/fixture/trust.pem" "$(command -v m68k-none-elf-nm)"
```

The counter accepts multiple PEM paths before the final tool path.
For the eight-root counts include the RSA-2048/P-256 trust bundle
first. Regenerated certificates can change lengths and counts. Use
the [four-fixture procedure](../2026-12-10-arm-import/README.md#reproduction)
with `('mixed4096', 3, '0403')` to run all fixtures three times per
board and build. Bind each client to the matching library with
[bind-release-image.py](../../bind-release-image.py). Use AES-128-GCM
with the mixed fixture for the [separate profile](../../README.md#full-and-resumed-tls-13-handshakes).
Test Browser against the RSA-2048 server and repeat the
[one-bit issuer signature check](../2026-12-11-arm-rsa-cert-cache/README.md#reproduction)
with the candidate Full library.
