# SHA-256 and HMAC-SHA256 on the PXA255 and PXA270

The baseline is `b17cf8e`, the P-256 optimization. Both builds use the
same ARMv4T target, 68K bridge and request format. The ARM image shrank
from 60,364 to 56,180 bytes and the full ARM PRC from 710,123 to 705,939
bytes. The Palm timings below come from CloudpilotEmu at 100 MIPS with a
100 Hz guest clock. Physical XScale cache and pipeline costs remain
unmeasured.

## Offline Palm timings

Each operation uses one `PceNativeCall` with the initial state and block
data already in the request. The one-block case uses padded `abc`. The
eight-block case compresses 512 zero bytes and adds the final padding
outside the timer. Each batch checks the full digest.

| SHA-256 | Tungsten E2 (PXA255) | Less time | Palm TX (PXA270) | Less time |
| --- | ---: | ---: | ---: | ---: |
| One block | 38.452 → 32.959 µs | 14.3% | 38.452 → 32.959 µs | 14.3% |
| Eight blocks | 205.078 → 170.898 µs | 16.7% | 214.844 → 170.898 µs | 20.5% |

Each value is the pooled median of ten batches from two sessions. We
re-extracted the four baseline sessions from the previous P-256 study
and checked the original databases, both PRCs, emulator and board image
hashes. All four new sessions passed the 5% control check on both 16 KiB
record operations, ChaCha20-Poly1305 encryption and AES-GCM decryption.
The two emulators reached the same new medians. Their different percentage
gains for eight blocks reflect the difference between the baseline medians.
[All 80 samples](offline-samples.csv) · [Run medians](offline-comparison.csv) ·
[Controls](offline-controls.csv) · [Method and hashes](offline-metadata.json)

## TLS 1.3 session opens

Median session open times were unchanged in all six comparisons. Mean
changes were at most 1.33 ms in either direction. The 10 ms clock and
overlapping sample ranges leave no clear evidence of a handshake speedup.

| Open | E2 mean (ms) | E2 median (ms) | TX mean (ms) | TX median (ms) |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 224.7 → 225.3 | 220 → 220 | 228.0 → 228.0 | 230 → 230 |
| Warm full | 118.7 → 118.0 | 120 → 120 | 118.0 → 116.7 | 120 → 120 |
| Resumed | 80.7 → 82.0 | 80 → 80 | 83.3 → 82.0 | 80 → 80 |

Each cell compares 15 opens per build, five in each of three independent
sessions. Timing starts after TCP connects and ends when the handshake
completes. Cold opens include engine loading and trust setup. The release
client verified the certificate against the same eight roots. The OpenSSL
server confirmed P-256, `TLS_CHACHA20_POLY1305_SHA256`, one ClientHello
and the expected resumption state on each connection.

We reused the 90 baseline observations after matching the original Palm
databases and server logs to the [P-256 study](../2026-12-08-arm-p256)
and verifying the binary and session hashes. The optimized build ran 90
new connections.
[All 180 opens](handshake-samples.csv) · [Ranges](handshake-summary.csv) ·
[Changes](handshake-comparison.csv) · [Fixture and hashes](handshake-metadata.json)

## Native instructions and stack

The ARMv4T routine keeps the eight working words in registers. The first
16 rounds use the input words, then three groups of 16 expand the schedule
in place. Both the round registers and the schedule offsets repeat every
16 rounds. Folding rotations into additions and carrying the previous
round's XOR into the majority function saves work in all four groups.
HMAC copies whole aligned words when available and pads in native words.

Unicorn produced the same counts on both XScale CPU models. Counts include
the ARMlet dispatch and exclude the 68K bridge and trap. HMAC sizes below
give the key length followed by the message length, in bytes.

| Operation | Before | After, aligned | Fewer | After, offsets 1–3 | Fewer |
| --- | ---: | ---: | ---: | ---: | ---: |
| SHA-256, one block | 2,703 | 2,164 | 19.9% | 2,248 | 16.8% |
| SHA-256, eight blocks | 19,153 | 15,793 | 17.5% | 16,465 | 14.0% |
| HMAC, 32 / 32 | 10,820 | 8,575 | 20.7% | 8,851 | 18.2% |
| HMAC, 32 / 55 | 10,843 | 8,597 | 20.7% | 8,928 | 17.7% |
| HMAC, 32 / 56 | 13,386 | 10,576 | 21.0% | 10,924 | 18.4% |
| HMAC, 64 / 119 | 13,641 | 10,612 | 22.2% | 11,323 | 17.0% |

The 56-byte message requires an extra padding block in the inner hash.
The [instruction counts](instructions.csv) and [stack measurements](stack.csv)
each cover 2,016 comparisons, including all eight SHA batch sizes, every
supported HMAC key and message length, and offsets 0–3. Native stack
reservation fell from 840 to 712 bytes for every measured call. An
additional exhaustive run crossed all 65 key lengths with all 120 message
lengths at each offset on both models. All 62,400 HMAC comparisons matched
Python's `hmac` and used 17.0–22.3% fewer instructions.

## Verification and reproduction

The [oracle suite](../../../tests/crypto_oracle_test.py) checks 72 SHA-256
and 720 HMAC-SHA256 cases on the host, TI925T, PXA255 and PXA270. It
includes chained batches, padding boundaries and invalid requests. The
[direct routine checks](check-sha256.py) match the object sections to the
native image, then test every message length from 0 to 503 bytes against
`hashlib` on each CPU. They check the input and output guards, stack
restoration, saved registers and erasure of the 64-byte schedule.

Build each revision separately. Save `library/build/palm/armc0001.bin`
as `baseline.bin` and `candidate.bin` respectively, along with the matching
library and benchmark PRCs. Use the project's Unicorn environment and the
candidate object for the direct checks, which require `arm-none-eabi-objcopy`.

```sh
make check
make -C library test-arm
make -C library test-prc benchmark-palm
bench=library/bench/baselines/2026-12-08-arm-sha256
python3 "$bench/count-sha256.py" baseline.bin candidate.bin
python3 "$bench/count-sha256.py" --stack baseline.bin candidate.bin
python3 "$bench/count-sha256.py" --all-hmac baseline.bin candidate.bin
python3 "$bench/check-sha256.py" candidate.bin library/build/palm/armlet.o
```

For [Palm benchmarks](../../README.md), use the same saved sessions and
`--mips 100`. Run each offline PRC with its matching library, and use the
unprofiled release client and local P-256 server for the TLS measurements.
