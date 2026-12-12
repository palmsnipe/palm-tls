# ARM temporary buffer clearing

Baseline `2ecd0a7` contains the preceding Poly1305 change. This study
changes the shared [ClearSecret routine](../../../arm/multiply.c).
There is less fixed work at the end of a cryptographic operation.
Short records benefit most. The key schedule, cipher rounds and
authentication rules are unchanged.

## Native instructions

The [operation probe](count-operations.py) runs both extracted native
images under Unicorn. The table gives counts for an aligned request,
including ARM dispatch. The last column is the range of reductions
over all four request offsets. Both XScale models gave the same counts.

| Operation | Before | After | Fewer instructions |
| --- | ---: | ---: | ---: |
| ChaCha20-Poly1305 seal, 37 B | 3,002 | 2,799 | 6.76–12.02% |
| ChaCha20-Poly1305 open, 37 B | 3,051 | 2,848 | 6.65–11.84% |
| AES-128-GCM cached seal, 37 B | 6,484 | 6,421 | 0.97–2.25% |
| AES-128-GCM cached open, 37 B | 6,533 | 6,468 | 0.99–2.26% |
| AES-128-GCM uncached seal, 37 B | 9,600 | 8,880 | 7.50–8.30% |
| AES-128-GCM uncached open, 37 B | 9,649 | 8,927 | 7.48–8.28% |
| HMAC-SHA256, 32 B | 8,583 | 8,416 | 1.89–1.95% |
| HMAC-SHA384, 48 B | 33,217 | 32,972 | 0.73–0.74% |
| SHA-256, one block | 2,167 | 2,148 | 0.84–0.88% |
| SHA-384 or SHA-512, one block | 8,441 | 8,397 | 0.51–0.52% |

The records used aligned in-place buffers and five bytes of AAD.
Cached GCM reused an initialized context. The uncached fallback
erases an extra 752 bytes of expanded keys and GHASH tables on each
call. Both HMACs used keys of the digest length. All 136 comparisons
used fewer instructions. At 16 KiB the savings were below 0.15%.
The 88 short-operation stack checks showed no change in reservation
or deepest access. [Instructions and stack depths](operations.csv)

## Paired Palm timings

The [driver](paired.py) reuses the [Poly1305 benchmark](../2026-12-11-arm-poly1305/paired.py)
to embed both ARM images in one Palm app. Each trial used two launches
per model with the native resource slots reversed. Each launch warmed
both images and ran five pairs per operation, alternating which image
ran first. All three trials used the same apps and fresh copies of the
original sessions.

The 100 Hz guest clock timed batches of 8,192 ChaCha20-Poly1305 seals,
4,096 uncached AES-128-GCM seals or 4,096 HMAC-SHA256 operations.
The timed loop includes the native call, restoring the erased state
or key for each seal, and checking the return status. These requests
and the separate record buffers were word aligned. After each batch
the app checked the output against Node/OpenSSL or Python, the inputs
and the relevant cleared request bytes. The three trials timed
1,966,080 calls on cp-uarm at 100 MIPS.

Changes below compare median time per call in each trial. Negative
numbers mean less time. The last column takes the median percentage
change within the 30 matched pairs for each operation, so adjacent
samples have equal weight despite changes in host load.

| Model | Operation | First | Second | Third | Median paired change |
| --- | --- | ---: | ---: | ---: | ---: |
| E2 / PXA255 | ChaCha20-Poly1305 seal, 37 B | −7.14% | −6.25% | −3.23% | −5.12% |
| E2 / PXA255 | Uncached AES-128-GCM seal, 37 B | +0.85% | −5.81% | −6.98% | −6.43% |
| E2 / PXA255 | HMAC-SHA256, 32 B | −0.99% | −2.70% | −2.70% | −2.70% |
| TX / PXA270 | ChaCha20-Poly1305 seal, 37 B | −2.80% | −4.35% | −4.35% | −3.24% |
| TX / PXA270 | Uncached AES-128-GCM seal, 37 B | −10.76% | −7.27% | −9.80% | −7.95% |
| TX / PXA270 | HMAC-SHA256, 32 B | −6.19% | −2.53% | −2.67% | −2.63% |

Of 180 pairs, 137 were faster, 14 tied and 29 were slower. The E2
uncached AES median rose slightly in the first trial. Pooling by
build across all three trials gives identical E2 HMAC medians,
although 21 of 30 individual pairs improved. The 10 ms guest tick
and other host jobs limit the precision of these estimates.

The launch checks counted processes named exactly `cp-uarm`.
Other instances were present at all four first-trial launches
and the first two launches of the repeat. A separate monitor for
the third trial initially used truncated process names. We discarded
that counter. A corrected check using full arguments detected a
differently named emulator in all 47 samples over the last part of
the trial. None of the trials establishes performance on an idle
host or a physical XScale device.

[First trial](paired-summary.csv) · [Raw ticks](paired-samples.csv) · [Launch checks](paired-checks.json)

[Second trial](repeat-summary.csv) · [Raw ticks](repeat-samples.csv) · [Launch checks](repeat-checks.json)

[Third trial](third-summary.csv) · [Raw ticks](third-samples.csv) · [Launch checks](third-checks.json) · [Host monitor](third-monitor.json)

[Combined](combined.csv) · [Recalculate](summarize.py)

## Implementation and validation

The previous ARM code used a word loop on aligned addresses and
a byte loop for an entire unaligned buffer. The shared ARMv4T
routine writes at most three leading bytes to reach a word boundary.
Three store-multiple instructions then clear 12 + 12 + 8 bytes per
iteration. Subtracting 32 from a shorter remainder preserves its
low five bits. The final stores use those bits to write exactly
16, 8, 4, 2 and 1 bytes as needed. The routine has no data loads
or stack frame. The portable volatile byte loop remains in place.

The [linked routine probe](check-clear.py) exercised 117 lengths
from zero through 2,048 bytes, four alignments and three data
patterns on TI925T, PXA255 and PXA270. All 4,212 calls wrote zeros
throughout the requested span, including already-zero buffers.
The checks covered bounds, alignment, preserved registers, stack
use and return. For a given length and alignment the instruction
and write address traces matched across input patterns.
[Probe results](clear.csv)

The [crypto oracle](../../../tests/crypto_oracle_test.py) also
checks the zero-operand multiplication path for 1–33 output digits
at every offset. The host and three ARM models passed all 496
generic multiplication cases and the other crypto suites.

Only `armc:1` changed across the four ARM packages. The native
image fell from 55,140 to 54,532 bytes. The four ARM engine ELFs
and every resource in the three 68K packages matched the baseline.
[Packages and hashes](package-checks.json)

Both emulators ran the full package through the mixed certificate
fixture with AES-128-GCM. The [profile](mixed-profile.csv) includes
60 rechecked baseline and 60 new connections. The [six regressions](mixed-checks.json)
covered trust ownership, hostname checks and bad CAs, purge,
cancellation, cooperative slot isolation and full and resumed TLS 1.2.
Another 30 connections exercised ChaCha20-Poly1305 on the full build
and 30 exercised RSA and AES-256-GCM on the Browser build.
These integration checks are separate from the timing comparison.
[Connection checks](smoke-checks.json)

## Reproduction

From the repository root, run `make check` and `make -C library profiles`
at `2ecd0a7`. Save `library/build/palm/armc0001.bin` as `baseline.bin`
and `library/build/palm/PalmTLSArm.prc` as `baseline.prc`. Repeat
the builds with the candidate. Use Python with the project's Unicorn
dependencies and put `arm-none-eabi-objcopy` on the search path.

```sh
study=library/bench/baselines/2026-12-11-arm-clear
image=library/build/palm/armc0001.bin
make -C library ARM_TEST_PYTHON="$(command -v python3)" test-arm
python3 -B "$study/check-clear.py" "$image" library/build/palm/armlet.o
python3 -B "$study/count-operations.py" baseline.bin "$image"
python3 -B "$study/summarize.py"
```

Export `CP_UARM`, `E2_SESSION` and `TX_SESSION` for the [Palm benchmarks](../../README.md).
Use a private directory for the app builds, sessions and backups.
The summary script reads the CSVs alongside it. To repeat the timed
trial with the original app images, copy both app directories into
a fresh private directory and select the driver's run mode.

```sh
work=$(mktemp -d)
python3 -B "$study/paired.py" "$work/first" baseline.prc library/build/palm/PalmTLSArm.prc
mkdir "$work/repeat"
cp -R "$work/first/app-1" "$work/first/app-2" "$work/repeat/"
python3 -B "$study/paired.py" "$work/repeat" baseline.prc library/build/palm/PalmTLSArm.prc --mode run
```
