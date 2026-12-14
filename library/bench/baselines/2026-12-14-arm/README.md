# ARM measurements after PalmTLS 0.1.16

Round 0 is a local build of `ef21a7b`. Each comparison uses the previous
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
physical device timings.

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
