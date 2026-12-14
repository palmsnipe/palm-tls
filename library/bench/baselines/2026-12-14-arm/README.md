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
