# P-256 field arithmetic on the PXA255 and PXA270

The baseline is `8ee0486`, the ChaCha20-Poly1305 optimization. Both builds
use the same ARMv4T target and the same P-256 tables. The Tungsten E2
(PXA255) and Palm TX (PXA270) ran in CloudpilotEmu at 100 MIPS with a
100 Hz Palm clock. Physical XScale pipeline, multiplier and cache costs
remain unmeasured.

## TLS 1.3 session opens

Each build and board ran three fresh sessions. Every session included
five sets of cold full, warm full and resumed opens. Cold opens purged the
cached engine and trust context. Timings start after TCP connects and end
at handshake completion. The local OpenSSL server confirmed P-256,
`TLS_CHACHA20_POLY1305_SHA256`, one ClientHello and the expected resumption
state. The Palm client verified the server certificate against the same
eight-root bundle and checked the response on each connection.

| Session open | E2 mean (ms) | E2 median (ms) | TX mean (ms) | TX median (ms) |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 235.3 → 224.7 | 240 → 220 | 238.0 → 228.0 | 240 → 230 |
| Warm full | 128.7 → 118.7 | 130 → 120 | 122.7 → 118.0 | 120 → 120 |
| Resumed | 81.3 → 80.7 | 80 → 80 | 87.3 → 83.3 | 90 → 80 |

Each cell compares 15 opens per build. Cold mean latency fell by about
one 10 ms clock tick on both boards. The TX warm median held steady.
All four resumed series spanned 80–90 ms, so the results provide little
evidence for a change in resumption latency.
[All 180 sessions](handshake-samples.csv) · [Medians and ranges](handshake-summary.csv) ·
[Changes by board](handshake-comparison.csv) · [Fixture and hashes](handshake-metadata.json)

## Offline Palm timings

Each operation uses the production native image and a Palm
`PceNativeCall`. The table gives pooled medians for ten timed batches
per build and board, five from each of two sessions. Each field call
chains 128 operations to amortize the crossing and conversion costs.

| Operation | E2 before → after | Less time | TX before → after | Less time |
| --- | ---: | ---: | ---: | ---: |
| Field multiply (µs) | 3.967 → 3.510 | 11.5% | 3.967 → 3.662 | 7.7% |
| Field square (µs) | 3.510 → 2.518 | 28.3% | 3.510 → 2.899 | 17.4% |
| Wide reduction (µs) | 2.098 → 1.640 | 21.8% | 2.098 → 1.831 | 12.7% |
| Fixed base, affine (ms) | 4.688 → 3.750 | 20.0% | 4.688 → 4.297 | 8.3% |
| General point, affine (ms) | 14.062 → 11.406 | 18.9% | 14.375 → 13.125 | 8.7% |
| Jacobian to affine (ms) | 0.938 → 0.674 | 28.1% | 0.957 → 0.801 | 16.3% |
| Double scalar, generator on left (ms) | 12.188 → 10.000 | 17.9% | 12.500 → 11.719 | 6.2% |

The baseline reuses the four sessions from the preceding ChaCha20 study
after checking the original database exports and matching the binaries,
emulator and saved sessions. Candidate runs required both 16 KiB symmetric
cipher control medians to be within 5% of their baseline references.
One E2 run landed exactly on the inclusive limit. A TX run exceeded the
AES-GCM reference by 10% and was repeated. Both accepted TX runs matched
the controls, but their point timings still varied substantially.
[All 400 samples](offline-samples.csv) · [Per-session medians](offline-comparison.csv) ·
[All trials and controls](offline-controls.csv) · [Method and hashes](offline-metadata.json)

Because the TX timings varied, we also ran a fresh baseline and candidate
back-to-back on the TX, retaining every batch separately from the primary
comparison. Both control medians were identical across builds. General-point
multiplication again took 8.7% less time, and fixed-base multiplication
took 10.0% less. The standalone field multiply showed no measurable change
in this pair. The timing differences between these emulators should not be
read as hardware differences. [All 120 additional samples](offline-tx-pair.csv)

## Native instructions

Field multiplication and squaring together accounted for 87% of the
baseline general-point multiplication and 90% of the generator-based
verification workload. Unicorn produced the same counts for both CPU
models and all four request offsets. The counts include the ARMlet
dispatch and exclude the 68K bridge and trap.

| Operation | Before | After | Fewer instructions |
| --- | ---: | ---: | ---: |
| 128 field multiplications | 49,370 | 44,250 | 10.4% |
| 128 field squares | 44,412 | 29,820 | 32.9% |
| 128 wide reductions | 25,594 | 19,834 | 22.5% |
| Fixed base, raw Jacobian | 374,428 | 310,511 | 17.1% |
| Fixed base, affine | 467,143 | 373,402 | 20.1% |
| General point, affine | 1,402,950 | 1,113,448 | 20.6% |
| Jacobian to affine | 93,434 | 63,610 | 31.9% |
| Double scalar, generator on left | 1,224,844 | 998,128 | 18.5% |
| Projective verification, generator on left | 1,133,108 | 936,022 | 17.4% |
| Order preparation | 46,106 | 46,106 | 0% |

The projective verification row covers the point operation and the final
comparison. Order preparation runs separately. The verifier uses public
scalars, so its cost varies with the input. [All 168 comparisons](instructions.csv)

The ARM image shrank from 61,420 to 60,364 bytes. The full ARM library
shrank from 711,179 to 710,123 bytes. The standalone field-multiply
diagnostic now reserves 864 bytes of native stack, up from 804. The point
operations already needed the square's 104-byte frame, so their peak
reservations stayed at 832 bytes for fixed-base multiplication, 2,744 for
general-point multiplication, 4,448 for double-scalar addition and 4,600
for projective verification. [All 42 stack probes](stack.csv)

## Arithmetic and private lookups

Multiplication keeps eight running product words in registers and stores
one completed low word per row. Squaring accumulates 28 distinct cross
products, doubles their sum and adds eight diagonal squares in one carry
chain. Both paths finish reading the inputs before writing the result
and erase their 64-byte temporary product.

Write the 512-bit product as `H*R + L`, where `B = 2^32`, `R = B^8` and
`p = R - B^7 + B^6 + B^3 - 1`. The Montgomery correction is the unique
`m` below `R` for which `L + m*p` is divisible by `R`. The identity
`m = L + m*B^3 + m*B^6 - m*B^7 (mod R)` gives its eight words from low
to high. Three short carry chains produce the words, two carry bits and
one borrow. The quotient before adding `H` is

```
(L + m*p) / R = m - (m >> 32) + (m >> 64) + (m >> 160)
                  + carry3 + carry6 - borrow7
```

Subtracting first keeps the intermediate results nonnegative. If `m` is
zero, then `L` and the borrow are zero too. The quotient is at most `p`,
so the additions fit in eight words until the final addition of `H`.
Since `H < p`, one masked subtraction then suffices.

The private table scan uses the [earlier selector trial](../2026-12-03-arm-xscale/p256-selector.patch).
It loads all 31 generator rows or all 15 general-point rows in order and
uses conditional register moves to keep the selected coordinate. The loop
branch depends only on the public row count. Comparisons of field and
private-scalar traces check control flow and data addresses. They cannot
establish constant-time execution on physical processors.

## Verification and reproduction

The host, TI925T, PXA255 and PXA270 each passed 1,991 field chains,
69 inversions or maps, 124 scalar products and 183 double-scalar cases.
The [oracle tests](../../../tests/crypto_oracle_test.py) exercise all eight
carry and borrow combinations, each pair of cross-product limbs, every
comb and general-point digit, mapped and raw results, and invalid inputs.
The [direct product checks](check-products.py) locate the two leaf routines
in the extracted binary using their matching object sections. Per CPU,
1,068 multiplies and 712 squares check both operand aliases where applicable,
scratch erasure, output guards, saved registers and stack restoration.

Build both revisions separately and save each native image, full ARM PRC
and offline benchmark. Use the project's Unicorn environment to run the
probes. The optional direct checks also use `arm-none-eabi-objcopy` and the
candidate's matching `armlet.o`.

```sh
make check
make -C library test-arm
make -C library test-prc benchmark-palm
bench=library/bench/baselines/2026-12-08-arm-p256
python3 "$bench/count-p256.py" baseline.bin candidate.bin
python3 "$bench/count-p256.py" --stack baseline.bin candidate.bin
python3 "$bench/count-p256.py" --traces baseline.bin candidate.bin
python3 "$bench/check-products.py" candidate.bin library/build/palm/armlet.o
```

For Palm timing, use the same saved board sessions and `--mips 100`.
Run the offline benchmark with its matching library and the unprofiled
release client with the local P-256 server. [Palm benchmark instructions](../../README.md)
