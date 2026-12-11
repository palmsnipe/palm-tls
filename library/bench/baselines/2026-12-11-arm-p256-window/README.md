# Signed P-256 windows for ARM key agreement

The ARMlet now uses **6.16% fewer instructions and 480 fewer bytes
of stack** to multiply a general P-256 point and return affine
coordinates. This is the operation used for ECDHE with a typical
server key. The TLS 1.3 timing changes were small and mixed.

## Native work

The results compare `25ed848` with the new ARM image under Unicorn.
Each count includes command dispatch. Both XScale models and all four
request offsets gave identical counts for each measured vector.

| Operation | ARM instructions | Reduction | Peak native stack |
| --- | ---: | ---: | ---: |
| General point, affine | 1,113,454 → 1,044,911 | 6.16% | 2,744 → 2,264 B |
| General point, Jacobian | 1,050,563 → 982,020 | 6.52% | 2,744 → 2,264 B |
| Generator, affine | 373,412 → 371,113 | 0.62% | 856 → 872 B |
| Projective verification, generator on left | 936,027 → 935,775 | 0.03% | 4,600 → 4,600 B |

The generator still uses the comb table. Unrolling its masked coordinate
selection saves instructions after separating the shared addition formula.
The fixed-base path needs 16 more stack bytes. The key generation command
also grew by 16 stack bytes to 888. Verification uses public scalars and
its cost varies by input. The native image grew by 248 bytes to 52,628.
Only `armc:1` changed in the ARM packages. Full ARM is 706,831 bytes.
All standalone 68K package resources are unchanged.
[Instruction counts](instructions.csv) · [Stack measurements](stack.csv) ·
[Key generation traces](keygen-traces.csv)

## Palm timings

All Palm measurements used cp-uarm at 100 MIPS with the Tungsten E2
(PXA255) and Palm TX (PXA270) sessions. The guest clock has a 10 ms
tick. No physical device timings are available.

In a first test, each build ran in a separate guest session per board.
The median general-point time went from 11.172 to 11.328 ms on the E2
and 12.578 to 12.500 ms on the TX. Fixed-base medians increased by
6.25% and 6.73% despite a slightly lower instruction count. This
variation prompted a second test with both images in the same guest.
[Separate sessions](offline-samples.csv) · [Build and session hashes](offline-checks.json)

The paired test loads both images in one Palm app. Each session warms
up both images and times five pairs of batches, reversing the order
after each pair. The second session swaps the two resource slots. Each
batch includes 128 mapped general-point calls with `PceNativeCall`.
The app verifies the result after every batch. The table reports the
median per call across ten batches per build and board.

| Board | Before | After | Time saved |
| --- | ---: | ---: | ---: |
| E2 (PXA255) | 11.367 ms | 10.703 ms | 5.84% |
| TX (PXA270) | 13.125 ms | 12.305 ms | 6.25% |

The candidate was faster in all 20 pairs, including both slot orders.
Percentages use unrounded medians.

[Paired samples](paired-samples.csv) · [Paired checks](paired-checks.json)

## TLS 1.3 connections

Mean milliseconds from TCP connection through handshake completion
using Full ARM. Cold opens include engine load. Application I/O and
close follow the timer. Each cell compares 60 opens per build.

| Open | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 194.83 → 194.50 | 199.00 → 198.33 |
| Warm full | 81.83 → 82.67 | 81.00 → 82.00 |
| Resumed | 57.83 → 56.00 | 57.83 → 56.67 |

Twenty of the 24 per-fixture medians stayed unchanged. Two improved
by one tick. Both warm RSA-2048/RSA-2048 medians rose by one tick.
The largest shift in the pooled means was 1.83 ms. These measurements
do not establish a consistent change in end-to-end TLS latency.

All connections used P-256 ECDHE, `TLS_AES_256_GCM_SHA384` and eight
trust anchors. Issuer/server key pairs were RSA-2048/P-256, RSA-4096/P-256,
RSA-2048/RSA-2048 and P-256/P-256. Each board and build ran three sessions
per fixture with five opens of each type. We rechecked the 360 baseline
opens from the [certificate parsing study](../2026-12-11-arm-peer-lookup)
against the original backups and server logs. The candidate used fresh
copies of the same sessions with matching fixtures. The logs confirmed
one ClientHello per open, 360 ECDSA and 120 RSA-PSS handshake signatures
and 240 resumptions.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Provenance](handshake-metadata.json)

A separate profile of the RSA-2048/P-256 fixture used AES-128-GCM and
30 opens per board and build. The mean multiply phase including mapping
fell from 11.67 to 11.00 ms on the E2 and 11.33 to 10.67 ms on the TX.
All opens had one import, validation and multiplication. Both builds
passed the six regression checks including TLS 1.2 full and resumed
handshakes. On each board Browser completed ten full and five resumed
opens. Full ARM rejected a one-bit issuer signature change and accepted
the restored certificate.
[Agreement phases](agreement-profile.csv) · [Regression checks](profile-checks.json) ·
[Browser and signature checks](smoke-checks.json)

## Signed windows and exceptional cases

For the validated peer Q, the ARMlet builds the 16 odd multiples through
31Q. It adds 2Q repeatedly at a shared Jacobian Z. Each new row retains
the ratio between consecutive Z values. One inversion of the last Z
and a backward pass recover the affine coordinates without a separate
prefix-product array. These operations depend only on the public peer.

Reduce the input modulo the order n to get k. Select K = k for odd k
and K = n − k otherwise. A masked negation of the final Y reverses
the sign change. For the odd K, define `A_i = (K >> (5*i)) | 1`.
The leading prefix A₅₁ is one. Each digit `d_i = A_i − 32 A_(i+1)`
is an odd integer from −31 through 31. Starting at Q, the loop needs
255 doublings and 51 mixed additions, compared with 252 and 63 before.

The mixed addition requires distinct finite inputs. Before adding dQ,
the coefficient 32A is at least 32. Only the final window can reach n.
Equality modulo n would require 32A = n + d. Since A is odd and
n mod 64 is 17, the only possible digit is 15. That would give
K = n + 30, outside the allowed range. Opposite points occur only for
K = n, which produces infinity for zero modulo n. The command then
fails without writing the output.

The [window check](check-windows.py) observed all 32 signed digits at
each of 51 positions. It checked the X and Y row indices, both scalar
parities, raw Jacobian and mapped outputs, and buffer guards on three
CPU models. The main [oracle suite](../../../tests/crypto_oracle_test.py)
also compares branch and data-address traces across private inputs.
Those traces cannot establish operand-independent timing on physical
processors. [Window coverage](windows.csv)

## Reproduction

Run `make check` and `make -C library profiles` at `25ed848` and on
the candidate. Save each Full ARM PRC and `armc0001.bin` in separate
directories. Set `before` and `after` to the Full PRC paths. From the
candidate root with the Palm toolchain, Unicorn environment and
`arm-none-eabi-objcopy` on the path, run

```sh
make -C library test-arm
study=library/bench/baselines/2026-12-11-arm-p256-window
old="$(dirname "$before")/armc0001.bin"
new="$(dirname "$after")/armc0001.bin"
field="$study/../2026-12-08-arm-p256"
python3 -B "$field/count-p256.py" "$old" "$new"
python3 -B "$field/count-p256.py" "$old" "$new" --stack
python3 -B "$study/check-windows.py" "$new" library/build/palm/armlet.o
python3 -B "$study/../2026-12-11-arm-p256-keygen/trace-keygen.py" "$new"
```

Export `CP_UARM`, `E2_SESSION` and `TX_SESSION` pointing to the emulator
and initialized board images. Keep session copies, TLS test keys and
guest backups private. The [separate](offline.py) and [paired](paired.py)
tests build their own copies of the benchmark under a fresh directory.

```sh
work="$(mktemp -d)"
python3 -B "$study/offline.py" "$work/baseline" "$before" e2 tx
python3 -B "$study/offline.py" "$work/candidate" "$after" tx e2
python3 -B "$study/paired.py" "$work/pair" "$before" "$after"
```

Follow the [four-fixture TLS procedure](../2026-12-10-arm-import/README.md#reproduction)
with `('mixed4096', 3, '0403')` to give all four fixtures three runs.
Bind each client to its tested library with [bind-release-image.py](../../bind-release-image.py).
For the [profile](../../README.md#full-and-resumed-tls-13-handshakes),
use the mixed RSA-2048/P-256 fixture with AES-128-GCM. Run Browser
against the RSA-2048 server. Repeat the [one-bit signature check](../2026-12-11-arm-rsa-cert-cache/README.md#reproduction)
on the candidate Full PRC.
