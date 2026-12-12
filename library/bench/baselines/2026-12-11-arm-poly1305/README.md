# ARM Poly1305 for ChaCha20-Poly1305 records

The baseline is `7bcddf2`. Each library uses the same ChaCha20 block
function, tag comparison and request layout. The new ARMv4T code
accelerates the Poly1305 authenticator used for AAD, ciphertext and
the final length block.

## Paired record measurements

Median milliseconds per record in cp-uarm at 100 MIPS, including
the Palm native call and copying the 64-byte state.

| Model | Operation | Before ms | After ms | Time saved | Faster pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| Tungsten E2 / PXA255 | Seal 512 B | 0.166 | 0.151 | 8.82% | 9/10 |
| Tungsten E2 / PXA255 | Seal 16 KiB | 3.242 | 2.852 | 12.05% | 8/10 |
| Tungsten E2 / PXA255 | Open 16 KiB | 3.828 | 3.398 | 11.22% | 9/10 |
| Palm TX / PXA270 | Seal 512 B | 0.225 | 0.195 | 13.04% | 9/10 |
| Palm TX / PXA270 | Seal 16 KiB | 4.297 | 3.750 | 12.73% | 9/10 |
| Palm TX / PXA270 | Open 16 KiB | 3.477 | 3.242 | 6.74% | 9/10 |

The [test app](paired.py) embeds both ARM images and warms both before
timing. Each board ran two launches with reversed resource slots.
Each launch alternated the starting slot over five pairs per operation.
The 100 Hz clock measured batches of 1,024 short or 128 large records.
All used aligned, separate buffers and 13 AAD bytes. Each call restored
the state and checked status. After each batch the app checked the
plaintext, ciphertext, tag, AAD and cleared state using test vectors
from the [independent oracle](../../../tests/chacha_oracle.mjs).

Of 60 pairs, 53 were faster, one tied and six were slower. No other
cp-uarm process was detected at the four launches. The host also ran
build and test jobs during part of the study. Batch timings varied,
particularly for the E2 seals. These measurements describe the
emulator and do not predict exact physical XScale performance.
[51,200 timed calls](paired-samples.csv) · [Summary](paired-summary.csv) · [Checks](paired-checks.json)

## TLS 1.3 transfers

Each of 120 connections uploaded and downloaded 2 MiB in 128 blocks of
16 KiB per direction. The local OpenSSL server checked the numbered
blocks before acknowledging the upload. It then waited for a request
and returned each byte XORed with `0xa5`. The client verified the
reply. The timers include the acknowledgement and client verification
respectively, excluding handshakes. All connections negotiated
`TLS_CHACHA20_POLY1305_SHA256` and P-256 with one ClientHello, the
expected resumption state and a trust store of eight anchors.

Each pass used five cold, five warm and five resumed connections
per model and build. The second pass reversed the launch order.
The before and after rates divide 2,048 KiB by the median transfer
time across the two passes, with 30 samples per build. The pooled
rates divide total bytes by total time. All changes use unrounded
rates.

| Model | Direction | First median change | Reverse median change | Before KiB/s | After KiB/s | Combined median change | Pooled change |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| E2 | Upload | +3.61% | +2.33% | 2,381.40 | 2,467.47 | +3.61% | +3.48% |
| E2 | Download | +2.78% | +2.78% | 1,845.05 | 1,896.30 | +2.78% | +2.43% |
| TX | Upload | +14.71% | +2.15% | 1,969.23 | 2,155.79 | +9.47% | +8.47% |
| TX | Download | +8.04% | +1.82% | 1,765.52 | 1,845.05 | +4.50% | +4.66% |

Other cp-uarm processes overlapped three of the four launches in
the first pass. The TX baseline in particular ran much slower then.
No other cp-uarm process was detected during the reverse pass, so
its gains of 1.82–2.78% are the more useful estimate. Both passes
showed improvement in both directions. Host scheduling and the
10 ms guest timer limit the precision of these rates.

[Raw transfers](tls-bandwidth-samples.csv) · [Both passes and combined rates](tls-bandwidth-comparison.csv) · [Launch records and hashes](tls-metadata.json) · [Recalculation](summarize-tls.py)

## Native work and memory

Both XScale models gave identical instruction counts in Unicorn. The
table uses 13 AAD bytes and aligned, separate buffers unless indicated.
The 68K bridge and trap are outside these counts.

| Operation | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| Seal 16 B | 2,978 | 2,785 | 6.48% |
| Seal 512 B | 10,803 | 9,990 | 7.53% |
| Seal 4 KiB | 72,179 | 66,886 | 7.33% |
| Seal 16 KiB | 282,611 | 261,958 | 7.31% |
| Open 16 KiB | 282,660 | 262,007 | 7.31% |
| Seal 16 KiB in place at offset 1 | 337,907 | 303,942 | 10.05% |
| Seal 16 KiB with output at offset 3 | 376,563 | 343,622 | 8.75% |

All 576 [instruction comparisons](instructions.csv) improved by
5.90–10.36%. The 288 [stack measurements](stack.csv) used 513-byte
records with 0, 13 or 516 bytes of AAD. Stack reservation and deepest
access both fell from 432 to 408 bytes. The native image shrank from
55,300 to 55,140 bytes. Only `armc:1` changed across the four ARM
packages. All four engine ELFs and all resources in the three 68K
packages matched the baseline. [Package checks](package-checks.json)

## Implementation and verification

The [ARM loop](../../../arm/multiply.c) holds the five accumulator
words in r0–r4, the clamped multiplier in r5–r8 and three scaled words
in r9–r11. The first column produces a 64-bit product sum. As each
following column consumes its last scaled word, that register becomes
the high half of the new column. This avoids spilling intermediate
products to the stack. Unaligned blocks use byte or aligned halfword
loads around three aligned words. Only the final partial block needs
a zero-padded temporary copy.

With radix `B = 2^32`, each multiplier word is below `2^28` and
the three scaled words are below `5 × 2^26`. The high accumulator
word is at most four before adding a block, or six after the carry
and implicit high bit. For each column the incoming carry is below
`20 × 2^26`. Adding six times a scaled word leaves the seed below
`50 × 2^26 < B`, so the 32-bit multiply-accumulate is exact. Four
remaining products and the seed fit in 63 bits. The final high word
is below `11 × 2^28`, so multiplying its upper 30 bits by five fits
in one word. Folding this into the bottom of the accumulator restores
the high-word bound.

The [direct probe](check-poly.py) called the linked leaf 4,260 times
on TI925T, PXA255 and PXA270. It checked arithmetic modulo `2^130 − 5`,
maximal clamped words and carry inputs, every alignment, buffer
bounds, stack depth and preserved registers. At a fixed length and
alignment, the control and data address traces matched for different
keys and messages. This does not establish constant-time multiplier
behavior on physical processors. [Leaf results](leaf.csv)

The [crypto suite](../../../tests/crypto_oracle_test.py) passed 396
ChaCha20-Poly1305 cases per backend on the host and all three ARM
models, including every tail length at all offsets, failed tags and
in-place operation. It checked that failed opens left ciphertext and
destination buffers intact. The portable implementation also passed
540 direct padded-block tests.

The candidate Browser package completed 30 AES-256-GCM connections
using RSA signatures, ten full and five resumed per board.
[Browser checks](smoke-checks.json)

The mixed AES-128-GCM and P-256 fixture covered 60 candidate connections
and 60 rechecked baseline connections. The six regression checks passed
on both models, covering trust ownership, hostname checks and bad CAs,
purge, cancellation, cooperative slot isolation and full and resumed
TLS 1.2. These runs check compatibility. They use a different cipher
and ran under variable host load. [Profile](mixed-profile.csv) · [Checks](mixed-checks.json)

## Reproduction

From the repository root, build `7bcddf2` with `make check` and
`make -C library profiles`. Save `library/build/palm/PalmTLSArm.prc`
as `baseline.prc` and `library/build/palm/armc0001.bin` as
`baseline.bin`. Repeat the builds for the candidate, then run
`make -C library test-arm`. Use its Unicorn environment for the probes
and put `arm-none-eabi-objcopy` on the search path.

```sh
base=library/bench/baselines
study="$base/2026-12-11-arm-poly1305"
probe="$base/2026-12-08-arm-chacha-poly/count-records.py"
image=library/build/palm/armc0001.bin
python3 -B "$probe" baseline.bin "$image"
python3 -B "$probe" --stack baseline.bin "$image"
python3 -B "$study/check-poly.py" "$image" library/build/palm/armlet.o
python3 -B "$study/summarize-tls.py"
```

For paired timings, export `CP_UARM`, `E2_SESSION` and `TX_SESSION`
as described in [Palm benchmarks](../../README.md). Keep backups and
emulator sessions in a private directory.

```sh
work=$(mktemp -d)
python3 -B "$study/paired.py" "$work/paired" baseline.prc library/build/palm/PalmTLSArm.prc
```

For the transfers, apply the [2 MiB fixture](../2026-12-08-arm-chacha-poly/tls-2mib-fixture.patch)
to the benchmark client and local server in a scratch copy.
[Bind the client](../../bind-release-image.py) to each library and
run the release connection benchmark with P-256 and
`TLS_CHACHA20_POLY1305_SHA256` at 100 MIPS. Use the launch order in
[tls-metadata.json](tls-metadata.json) and a fresh copy of the same
session per launch. The client code and server hashes matched the
earlier fixture. The summary script reads the archived transfer samples.
