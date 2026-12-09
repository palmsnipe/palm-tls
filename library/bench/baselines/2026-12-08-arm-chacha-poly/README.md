# ChaCha20-Poly1305 on the PXA255 and PXA270

The baseline is `a99eeae`, the AES-GCM bulk optimization. The only resource
that changed in the full PalmTLS library and offline benchmark was
`armc:1`. The Tungsten E2 (PXA255) and Palm TX (PXA270) ran in CloudpilotEmu
at 100 MIPS with a 100 Hz Palm clock. The timings measure these emulator
configurations. They do not predict physical XScale cache, pipeline or
multiplier timing.

## TLS 1.3 application throughput

Both builds negotiated `TLS_CHACHA20_POLY1305_SHA256` with the local
OpenSSL server. Each connection transferred 2 MiB in each direction in
128 blocks of 16 KiB. The server verified the entire upload before
acknowledging it. The client started the download timer before requesting
the response and checked every block. The intervals include Palm NetLib
and TCP and exclude connection setup. Each median covers five cold, five
warm and five resumed connections.

| Board | Upload KiB/s | Gain | Download KiB/s | Gain |
| --- | ---: | ---: | ---: | ---: |
| Tungsten E2 (PXA255) | 1,950.48 → 2,155.79 | 10.53% | 1,575.38 → 1,706.67 | 8.33% |
| Palm TX (PXA270) | 1,950.48 → 2,155.79 | 10.53% | 1,563.36 → 1,692.56 | 8.26% |

The initial 256 KiB baseline took only 13–16 ticks per direction. We
increased the transfer size to 2 MiB before measuring the candidate so a
single tick would have less effect. Dividing total bytes by total time
over the 15 longer transfers gives upload gains of 10.62% and 10.58%
and download gains of 8.09% and 8.00% on the E2 and TX respectively.
[Both transfer sizes](tls-bandwidth-comparison.csv) ·
[All 120 connections](tls-bandwidth-samples.csv) ·
[Medians and ranges](tls-bandwidth-summary.csv) · [Setup and hashes](tls-metadata.json)

## Offline record timings

The Palm benchmark seals one aligned record per native call. Each cell
pools five batches from each of two sessions and gives median microseconds
per record. The benchmark converts 16 state words in 68K code each time.
The production bridge copies the already big-endian state instead, so
the fixed cost matters most when interpreting the 16-byte result.

| Payload | PXA255 before → after (µs) | PXA270 before → after (µs) | Less time |
| --- | ---: | ---: | ---: |
| 16 B | 180.66 → 175.78 | 180.66 → 175.78 | 2.7% |
| 512 B | 283.20 → 253.91 | 283.20 → 253.91 | 10.3% |
| 4 KiB | 1,054.69 → 859.38 | 1,054.69 → 859.38 | 18.5% |
| 16 KiB | 3,750.00 → 2,968.75 | 3,750.00 → 2,968.75 | 20.8% |

We reused the four baseline sessions from the AES-GCM bulk study after
matching the binary, benchmark, emulator and saved-session hashes. Before
timing the candidate, we set a 5% tolerance for the SHA-256 and AES-GCM
control medians relative to the pooled baseline. One TX trial exceeded
that tolerance on AES-GCM by recording 13,750 µs against 12,187.5 µs.
Its 16 KiB ChaCha20 seal took 3,281.25 µs. The replacement passed both
controls and matched the other TX session at all four sizes.
[Samples](offline-samples.csv) · [Per-session medians](offline-comparison.csv) ·
[All trials and controls](offline-controls.csv) · [Method and hashes](offline-metadata.json)

## ARM instructions and memory

Unicorn gave identical counts on both CPU models. The table shows seals
with the request at offset zero, 13 bytes of AAD and separate aligned
buffers unless indicated. The counts exclude 68K code and the Palm trap.

| Payload | Before | After | Fewer instructions |
| --- | ---: | ---: | ---: |
| 16 B | 3,409 | 2,970 | 12.9% |
| 64 B | 3,671 | 3,123 | 14.9% |
| 65 B | 4,787 | 4,089 | 14.6% |
| 512 B | 13,408 | 10,795 | 19.5% |
| 4 KiB | 91,304 | 72,171 | 21.0% |
| 16 KiB | 358,376 | 282,603 | 21.1% |
| 16 KiB in place, offset 1 | 454,888 | 337,899 | 25.7% |
| 16 KiB aligned input, output offset 3 | 454,888 | 376,555 | 17.2% |

An aligned 16 KiB open fell from 358,425 to 282,652 instructions. All 576
seal and open comparisons improved. The 288 stack comparisons use 513-byte
records with 0, 13 or 516 bytes of AAD. Peak stack reservation stayed at
592 bytes and the deepest access fell from 460 to 432 bytes. The ARM image
grew from 61,308 to 61,420 bytes and the full library from 711,067 to
711,179 bytes. The request layout and heap use are unchanged.
[Counts by layout](instructions.csv) · [Stack probes](stack.csv)

## Implementation and checks

ChaCha20 runs two double rounds per loop iteration and adds the original
state while the working words are still in registers. For equal nonzero
input and output offsets, a byte prefix aligns both buffers. The ARMlet
combines adjacent keystream words for 15 aligned XORs and finishes the
block bytewise. Differing offsets retain the byte-safe load and store path.

Poly1305 now computes 20 products per block instead of 25. Clamping makes
the three upper key words divisible by four. A product that wraps past
128 bits can therefore use five quarters of the corresponding key word
because `4 × 2^128 ≡ 5 (mod 2^130 − 5)`. After the final carry, adding
five detects whether the accumulator needs one subtraction of the modulus.
The tag check still precedes decryption. XScale multiply timing may depend
on operands, so matching instruction counts do not establish constant time.

The host, TI925T, PXA255 and PXA270 each passed 204 OpenSSL comparisons
covering sealing, opening, tampered tags, in-place buffers and every pair
of word offsets. Three two-block AAD inputs exercise final reduction at
−1, 0 and 1 modulo the prime. The tests check all guard bytes and verify
that failed in-place opens preserve the original ciphertext. Another 540 host
checks compare Poly1305 with Python integers, including values immediately
around the modulus, a carry into bit 130 and maximal clamped key words.
Both groups passed under undefined-behavior instrumentation on the host.
The four ARM library profiles and the offline benchmark contain the same
native image. [Oracle tests](../../../tests/crypto_oracle_test.py)

## Reproduction

Build each revision and save its native image, full ARM PRC and benchmark
PRC before switching builds. Run the probes in the project's Unicorn
environment with the two saved copies of `library/build/palm/armc0001.bin`.

```sh
make check
make -C library test-arm
make -C library test-prc benchmark-palm
bench=library/bench/baselines/2026-12-08-arm-chacha-poly
python3 "$bench/count-records.py" baseline.bin candidate.bin
python3 "$bench/count-records.py" --stack baseline.bin candidate.bin
```

For offline timing, run the matched library and benchmark twice per board
from the same saved session at `--mips 100`. For application throughput,
apply the corresponding fixture to the release client and local server,
select the ChaCha20-Poly1305 suite and run 15 connections per build and
board. [Palm benchmark instructions](../../README.md) ·
[2 MiB fixture](tls-2mib-fixture.patch) ·
[256 KiB fixture](../2026-12-03-arm-aes-record/tls-bandwidth-fixture.patch)
