# ARM TLS 1.3 transcript hashes, Finished and HKDF

Compared with `21e335b`, the ARM TLS 1.3 engine cut mean resumption
time by **14.29% on the Tungsten E2 and 14.12% on the Palm TX**.
All four certificate chains showed lower mean cold, warm and resumed
open times on both emulators.

## TLS 1.3 connections

Mean open time in guest milliseconds on cp-uarm at 100 MIPS, with
P-256 ECDHE, eight trust anchors and `TLS_AES_256_GCM_SHA384`. Each
cell compares 60 opens per build. The [client](../../release.c) starts
the timer after TCP connects and stops when TLS can carry application
data. Cold opens include engine loading. The guest clock ticks every
10 ms. Fractional values come from averaging multiple samples. Timing
on physical devices may differ.

| Open | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 174.00 → 168.17 (−3.35%) | 179.17 → 172.67 (−3.63%) |
| Warm full | 81.67 → 75.33 (−7.76%) | 79.17 → 74.17 (−6.32%) |
| Resumed | 57.17 → 49.00 (−14.29%) | 56.67 → 48.67 (−14.12%) |

Percentages use the unrounded means. All eight resumption medians
fell from 60 to 50 ms. Across all 24 comparisons, 19 medians fell
by one tick and five held steady. Individual sessions varied. One
five-open warm batch on the TX was 8 ms slower on average. Mean cold
engine loading rose from 31.00 to 31.83 ms on the E2 and from 35.17
to 35.50 ms on the TX.

The four issuer and server key pairs were RSA-2048 and P-256, RSA-4096
and P-256, two RSA-2048 keys, and two P-256 keys. Each board and build
used three fresh emulator sessions per pair, with five cold, warm and
resumed opens in each session. We rechecked the 360 baseline opens from
the [X.509 study](../2026-12-11-arm-x509) against the original guest
databases and server logs. The candidate used the same four clients,
certificate fixtures, board images and emulator in 24 new sessions.
The logs recorded one ClientHello per connection, 360 ECDSA signatures,
120 RSA-PSS signatures and 240 resumptions.

[All opens](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Run checks](handshake-metadata.json)

## SHA-256 checks

We also ran the mixed RSA-2048 issuer and P-256 server with two
SHA-256 suites. Each cell is a mean in milliseconds over five opens
per build. Both builds ran in fresh sessions, baseline first on the
E2 and candidate first on the TX. These smaller samples give less
precise timing estimates than the main comparison.

| Board and suite | Cold full | Warm full | Resumed |
| --- | ---: | ---: | ---: |
| E2 AES-128-GCM | 160 → 160 | 70 → 62 | 46 → 40 |
| E2 ChaCha20-Poly1305 | 154 → 156 | 68 → 62 | 42 → 34 |
| TX AES-128-GCM | 164 → 156 | 70 → 68 | 46 → 40 |
| TX ChaCha20-Poly1305 | 160 → 154 | 66 → 60 | 44 → 38 |

Warm and resumed opens were faster in all four cases. Cold means
fell on the TX. On the E2 the AES mean held steady and the ChaCha
mean rose 2 ms, equivalent to a single extra timer tick over five opens.
[SHA-256 samples](sha256-opens.csv) · [Run checks](sha256-checks.json)

A separate AES-128-GCM profile covered ten opens of each type
per board and build. Mean time in the key derivation and Finished
phases combined fell from 8.67 to 4.33 ms on the E2 and from 8.33
to 4.67 ms on the TX across all three types. Both builds passed
all six regression checks on both boards, including hostname and
bad CA handling, concurrent slot isolation, and full and resumed
TLS 1.2 connections.
[Phase timings](mixed-profile.csv) · [Profile checks](mixed-checks.json)

## Changes in the TLS 1.3 engine

The dedicated ARM TLS 1.3 engine now finishes a SHA-256 or SHA-384
snapshot by copying the chaining state and partial block into the
existing ARM request. The native transform consumes one or two padded
blocks in a single call. It leaves the live transcript intact. The
shortcut checks the buffered length and requires a total byte count
below 512 MiB so the bit length fits in the low 32 bits. Longer inputs
use wolfSSL's full-width finalization.

Finished and ticket binders use the existing native HMAC commands with
the transcript digest as input and no expansion counter. The bridge
only overwrites the digest on success. Single-block HKDF expansions
encode the TLS label directly in the request and append the first
counter byte. The key schedule uses the SHA-256 or SHA-384 digest of
the empty string when Derive-Secret explicitly requests it. These
constants are independent of all connection data.

The bridge erases the used state, inputs and output after a native
call. Requests that do not fit, disabled commands and failed calls
go through the original wolfSSL code, which can still use the existing
lower-level ARM hooks. No connection state is cached by this change.

Full ARM grew 1,352 bytes to 709,251. TLS13 grew 1,352 bytes and
Modern grew 1,348 bytes. Only the TLS 1.3 engine, its relocations and
alignment padding changed. The 52,956-byte native image, all Browser
resources and the standalone 68K package resources stayed byte-identical.

## Linked operation measurements

The [Unicorn probe](count-handshake.py) runs the linked 68K TLS engine
and its native ARM image. Both XScale models gave identical instruction
counts. Guest counts exclude the Palm OS implementations of system
traps, allocator internals and PACE translation. The allocation column
shows the peak live temporary heap requested by the measured operation.
The engine has already allocated its shared request.

| Operation | Guest instructions | Native instructions | ARM calls | Peak heap (bytes) |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 snapshot | 909 → 153 | 2,164 → 2,164 | 1 → 1 | 112 → 0 |
| SHA-384 snapshot | 1,395 → 153 | 8,428 → 8,428 | 1 → 1 | 216 → 0 |
| Finished with SHA-256 | 4,235 → 317 | 10,820 → 10,744 | 5 → 2 | 542 → 0 |
| Finished with SHA-384 | 5,820 → 320 | 42,140 → 41,642 | 5 → 2 | 542 → 0 |
| SHA-256 derived secret | 1,264 → 340 | 10,760 → 8,596 | 2 → 1 | 49 → 0 |
| SHA-384 derived secret | 1,608 → 414 | 41,650 → 33,222 | 2 → 1 | 65 → 0 |
| SHA-256 traffic secret expansion | 521 → 240 | 8,601 → 8,601 | 1 → 1 | 54 → 0 |
| SHA-384 traffic secret expansion | 550 → 235 | 33,225 → 33,225 | 1 → 1 | 70 → 0 |

The snapshot and Finished cases use a 301-byte transcript. Finished
includes the snapshot. At two-block padding boundaries the original
Finished path took six native calls and the candidate took two. The
derived secret uses the empty transcript. The traffic secret expansion
uses the precomputed digest of the 301-byte transcript as context.

The probe compared 112 operations with Python's hash and HMAC results.
It also ran 104 controls covering disabled acceleration, injected
failure with overwritten request output and the optional Finished
length pointer. The [host tests](../../../tests/hkdf_bridge_test.py)
check every buffered length, output overlap, truncation, bounds and
erasure on success and failure.
[Counts](transcript-instructions.csv) · [Inputs and checks](transcript-checks.json)

## Reproduction

Build `21e335b` and the candidate with `make bootstrap`, `make check`
and `make -C library profiles`. For each build, save
`library/build/palm/PalmTLSArm.prc`, `armc0001.bin` and
`arm/library-tls13.elf` together in one directory. Set `old` and `new`
to those directories. From the candidate root with the Palm toolchain
and the project's Unicorn environment on the path, run

```sh
make -C library test-arm
study=library/bench/baselines/2026-12-11-arm-transcript
python3 -B "$study/count-handshake.py" "$old" "$new" \
  "$(command -v m68k-none-elf-nm)"
```

The probe uses the linked Palm structures and the compiler's specialized
`DeriveKeyMsg` symbol for these two builds. Other toolchains or wolfSSL
revisions can change those offsets and symbols.

Use the [four-fixture procedure](../2026-12-10-arm-import/README.md#reproduction)
with `('mixed4096', 3, '0403')` for three sessions per fixture and
board. Bind each release client with [bind-release-image.py](../../bind-release-image.py).
For the two SHA-256 suites, repeat the mixed RSA-2048/P-256 fixture once
per build and board with the corresponding OpenSSL Ciphersuites setting.
Use the same fixture with AES-128-GCM for the [profile and regressions](../../README.md#full-and-resumed-tls-13-handshakes).
Keep test keys, session images and Palm backups private.
