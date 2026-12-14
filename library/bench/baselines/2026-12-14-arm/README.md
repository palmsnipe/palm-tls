# ARM measurements after PalmTLS 0.1.16

Round 0 is a local build of `ef21a7b` (v0.1.16). Each comparison uses the previous
round as its baseline. [Image hashes and package sizes](images.csv) identify
the builds. Each step changed only `armc:1` in the four ARM profiles.
The three 68K profiles retained identical resources.

Run from the repository root with the Palm toolchain, Node and the Unicorn
test environment on PATH. At each revision run `make -C library profiles`
and save `library/build/palm` under a separate directory. Set `a` and `b`
to the previous and current directories, respectively. All rounds run
`make check` and the crypto oracle on the extracted ARM image on TI925T,
PXA255 and PXA270. To repeat the latter, run `make -C library test-arm`.
The counts below measure instructions per native call, including dispatch.
Both PXA models gave the same counts. These are neither CPU cycles nor
physical device timings. This run used Apple Clang 21.0.0 targeting
ARMv4T, Unicorn 2.1.4 and Node 26.15.0. Use a fresh private directory
for `work` on each paired run and the same saved sessions for each
build. The E2 and TX sessions and their backups stay outside Git.

```sh
base=library/bench/baselines
study=$base/2026-12-14-arm
before=$a/armc0001.bin
after=$b/armc0001.bin
```

## 1. ChaCha20-Poly1305 short records

Process whole words within the last partial block. Equal nonzero buffer
offsets use a byte prefix and shifted keystream words. Different offsets
keep the byte loop. Aligned tags use four words and authentication still
precedes decryption. Unrolling state import in groups of four also helps
short records with misaligned requests.

With aligned addresses and 13 bytes of AAD, sealing 37 bytes dropped from
2,831 to 2,586 instructions. Opening 63 bytes dropped from 3,125 to 2,733.
[All 100 cases per CPU](chacha-count.csv) improved, including the
different-offset control. [Stack use](chacha-stack.csv) stayed at 408 bytes
for both short sizes. The image grew by 424 bytes. The expanded oracle
covers all 64 remainders at four in-place alignments and varies the
position of the corrupted tag byte.

```sh
python3 "$study/short-records.py" "$before" "$after"
python3 "$study/short-records.py" "$before" "$after" --stack
# Set CP_UARM, E2_SESSION and TX_SESSION to private local files.
python3 "$study/short-records.py" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc" --work "$work"
# Append --check to verify the saved guest results again.
```

The offline cp-uarm runs used a Tungsten E2 (PXA255) and Palm TX (PXA270)
at 100 MIPS. Each operation has ten pairs per board, alternating order
and reversing the two ARM resources halfway through. The 100 Hz clock
times batches of 8,192 calls including state restoration. Median time per
63-byte open fell from 40.28 to 36.62 µs on both boards (9.1%). The guest
checked output and state erasure. See [medians](paired-summary.csv),
[raw samples](paired-samples.csv) and [verification hashes](paired-checks.json).

## 2. SHA-384 and SHA-512 compression

For a rotated 64-bit word, XORing its 32-bit halves is equivalent to
rotating their XOR by the rotation count modulo 32. The compressor uses
that identity to recover the other half of a sum of rotations. The message
schedule now expands four words per loop. Aligned input loads fetch four
words together, while misaligned input still uses byte loads.

[Four aligned blocks](sha512-count.csv) fell from 32,223 to 29,983
instructions for either digest (7.0%). HMAC-SHA384 with a 48-byte key
and message fell from 32,972 to 30,732 (6.8%). [Stack](sha512-stack.csv)
stayed at 344 and 752 bytes respectively. The image grew by 240 bytes.
The extra transform probe checked 496 lengths and 1,024 raw transforms
per CPU, including saved registers, guard bytes and workspace erasure.

```sh
sha=$base/2026-12-10-arm-sha512
python3 "$sha/count-sha512.py" "$before" "$after"
python3 "$sha/count-sha512.py" "$before" "$after" --stack
python3 "$sha/check-sha512.py" "$after" "$b/armlet.o" library/build/host/armlet_oracle.so
```

## 3. AES-GCM table setup and partial GHASH blocks

The ARM path carries bits across four words with RRX when building each
nibble table. For a short final block the shared code now zeroes an aligned
buffer once and copies just the live bytes. Host C still provides the
reference table generator.

[Key setup and record counts](gcm.csv) use both key sizes, four request
offsets and aligned in-place data. Preparing AES-128 dropped from 3,210
to 2,964 instructions (7.7%) and AES-256 from 3,868 to 3,622 (6.4%).
Sealing 37 bytes with AES-128 and five bytes of AAD went from 8,820 to
8,408 on first cache use, 6,421 to 6,255 on reuse, and 8,880 to 8,468
without a cache. Only the tail change contributes on a cache hit.
Stack use stayed at 196 bytes for setup and 296 for records. The ARM
image shrank by 48 bytes.

```sh
python3 "$study/count-gcm.py" "$before" "$after"
# For the cumulative comparison use the local 0.1.16 build and round 3.
python3 "$study/paired-tls.py" "$work" "$v016/PalmTLSArm.prc" "$b/PalmTLSArm.prc"
# Repeat with --check to verify both PRCs, outputs and exported results.
```

The [paired run](records/paired-summary.csv) compares round 0 with round
3 using the same boards, clock and alternating order as round 1. Both
record seals use five bytes of AAD here. HMAC uses a 32-byte key and
message. Times are medians in µs per call including the guest wrapper.

| Operation | E2 before → after | TX before → after |
| --- | ---: | ---: |
| ChaCha20-Poly1305 seal, 37 bytes | 36.62 → 34.18 | 38.45 → 36.62 |
| AES-128-GCM seal, uncached, 37 bytes | 96.44 → 92.77 | 114.75 → 107.42 |
| HMAC-SHA384 | 332.03 → 312.50 | 351.56 → 317.38 |

[Samples](records/paired-samples.csv) include ties and two slower AES
pairs on the TX. [Verification hashes](records/paired-checks.json)
identify the paired resources and the exported guest data.

## 4. P-256 field multiplication

The first product row loads four limbs together. Subsequent rows reuse
the register whose low limb has just been stored, fitting three source
limbs in each load. This removes nine instructions per multiplication
without changing the multiply operands or carry order. The image shrank
by 40 bytes. [Stack depths](p256-stack.csv) stayed the same.

[Instruction counts](p256-count.csv) fell from 44,264 to 43,112 for 128
field multiplies, 1,003,474 to 989,191 for general affine multiplication
and 991,286 to 974,339 for valid ECDSA verification. The field and
private-scalar trace checks passed on both PXA models. The [window
checks](p256/window-checks.csv) and [key generation traces](p256/keygen-traces.csv)
also passed on TI925T.

The [paired medians](p256/paired-summary.csv) for general affine multiplication
fell by 0.6% on E2 and 1.8% on TX. Only five of ten pairs on each board
were faster. The unchanged order operation varied by a similar amount,
so the timing alone is inconclusive. See [samples](p256/paired-samples.csv)
and [run checks](p256/paired-checks.json).

```sh
probe=$base/2026-12-08-arm-p256/count-p256.py
python3 "$probe" "$before" "$after"
python3 "$probe" "$before" "$after" --stack
python3 "$probe" "$before" "$after" --traces
python3 "$base/2026-12-11-arm-p256-window/check-windows.py" "$after" "$b/armlet.o"
python3 "$base/2026-12-11-arm-p256-keygen/trace-keygen.py" "$after"
python3 "$base/2026-12-11-arm-p256-public-inverse/paired.py" "$work" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc"
# Recheck the guest data with --mode check.
```

## 5. RSA public exponentiation and multiplication

The multiply-add loop processes an initial four-word group with zero
incoming carry, then enters a 16-word loop at the required four-word
boundary. The first group avoids extra dispatch work for tiny products.
Montgomery reduction carries one overflow bit to the next high word
instead of scanning forward for each carry. The final subtraction
still checks the high bit against the borrow.

[All 144 measured public exponentiations](rsa.csv) took fewer
instructions. For the representative aligned input with exponent 65537
the [stack high-water mark](rsa-stack.csv) fell by eight bytes at each
width. The ARM image grew by 224 bytes in this round.

| Modulus | Instructions before → after | Reduction | Median E2 ms | Median TX ms |
| --- | ---: | ---: | ---: | ---: |
| 2048 | 567,840 → 524,684 | 7.6% | 7.19 → 6.72 | 6.48 → 6.41 |
| 3072 | 1,200,212 → 1,104,654 | 8.0% | 14.53 → 13.75 | 14.22 → 12.97 |
| 4096 | 2,071,204 → 1,902,136 | 8.2% | 25.94 → 23.75 | 24.69 → 22.81 |

The [timings](rsa/paired-summary.csv) use ten pairs per width per board,
with 64, 32 and 16 calls per batch respectively. [Samples](rsa/paired-samples.csv)
include all runs. The [launch checks](rsa/paired-checks.json) detected
four other emulator processes at the second E2 launch. The round 3
cumulative study also saw other emulators at both E2 launches. Host
load can affect these timings.

[Short maximal products](products.csv) took the same instruction count
through 15 limbs and fewer from 16 through 32. The additional correctness
probe checks 512 products across widths 1–128 and 147 reductions near
the input bounds per image and CPU. See also the [general arithmetic
counts](integer.csv) and [stack measurements](integer-stack.csv).
The main oracle now tests all row entries and tails and includes 4096-bit
standalone reductions.

```sh
python3 "$study/check-products.py" "$before" "$after"
rsa=$base/2026-12-10-arm-rsa65537/count-rsa65537.py
for image in "$before" "$after"; do
    python3 "$rsa" "$image"
    python3 "$rsa" "$image" --stack
done
# Join the two runs on CPU, command, modulus, case, offset and result length.
other=$base/2026-12-10-arm-rsa/count-rsa.py
python3 "$other" "$before" "$after"
python3 "$other" "$before" "$after" --stack
python3 "$base/2026-12-11-arm-rsa-conversion/paired.py" "$work" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc"
# Recheck the guest data with --mode check.
```

## All five rounds compared with v0.1.16

Repeating the instruction measurements with round 0 and round 5
reproduced the individual round results for ChaCha20-Poly1305, both
SHA-512 family digests, AES-GCM, P-256 and RSA-65537. The same comparison
for the seven packages found an increase of 800 bytes in each ARM profile,
from a 54,532-byte native image to 55,332 bytes. No 68K resource changed.

We repeated the round 3 paired experiment with the final build. The
[medians](final/paired-summary.csv) were lower in all six comparisons.

| Operation | E2 µs before → after | TX µs before → after |
| --- | ---: | ---: |
| ChaCha20-Poly1305 seal, 37 bytes | 38.45 → 36.62 | 43.95 → 40.89 |
| AES-128-GCM seal, uncached, 37 bytes | 115.97 → 114.75 | 125.73 → 124.51 |
| HMAC-SHA384 | 356.45 → 322.27 | 410.16 → 361.33 |

[All samples](final/paired-samples.csv) are included. Three of the four
[launch checks](final/paired-checks.json) recorded concurrent emulator
processes. Treat the elapsed times as estimates, particularly the small
AES-GCM differences. These batches measure individual operations and
do not establish a change in full TLS handshake time.

```sh
python3 "$study/paired-tls.py" "$work" "$v016/PalmTLSArm.prc" "$b/PalmTLSArm.prc"
python3 "$study/paired-tls.py" "$work" "$v016/PalmTLSArm.prc" "$b/PalmTLSArm.prc" --check
```
