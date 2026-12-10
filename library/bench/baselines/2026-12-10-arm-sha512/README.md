# ARM SHA-384 and SHA-512 compression

The baseline is `a7139e3`, which already runs short HMAC-SHA384 operations
in one ARM call. The [new loop](../../../arm/sha512_arm.inc) speeds up the
shared compression function. Of the 20 resources in the Full ARM library,
only `armc:1` changed. The native image shrank from 56,980 to 50,484 bytes
and the PRC from 707,147 to 700,651 bytes.

## Offline Palm timings

Each cell compares median time per SHA-512 call on CloudpilotEmu at
100 MIPS. These measurements include the Palm native call overhead.
Physical XScale cache and pipeline costs remain unmeasured.

| Device | One block | Time saved | Four blocks | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Tungsten E2 (PXA255) | 126.953 → 97.656 µs | 23.1% | 449.219 → 332.031 µs | 26.1% |
| Palm TX (PXA270) | 131.836 → 95.215 µs | 27.8% | 488.281 → 332.031 µs | 32.0% |

Each operation made one `PceNativeCall` with the initial state and
input already in the request. One block held padded `abc`. Four blocks
held 512 zero bytes, with the padding block processed outside the timer.
Every batch checked the full digest. Each median pools five timed batches
from each of two fresh sessions. The runner calibrated the iteration count
to at least 20 ticks before collecting each set of five samples. All eight
sessions passed the AES-GCM and ChaCha20-Poly1305 timing controls.
[80 batches](offline-samples.csv) · [Per-run medians](offline-comparison.csv) ·
[Controls](offline-controls.csv) · [Setup and hashes](offline-metadata.json)

## TLS 1.3 session opens

| Case | E2 mean | E2 median | TX mean | TX median |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 242.00 → 240.00 ms | 240 → 240 ms | 244.00 → 240.00 ms | 240 → 240 ms |
| Warm full | 132.67 → 128.67 ms | 130 → 130 ms | 134.00 → 129.33 ms | 130 → 130 ms |
| Resumed | 98.67 → 93.33 ms | 100 → 90 ms | 99.33 → 96.67 ms | 100 → 100 ms |

The means fell by 2.0–5.3 ms, less than one 10 ms guest clock tick.
Only the E2 resumed median changed. The ranges overlap in every case.
The offline batches provide better timing resolution for the compression
change than an individual handshake.

Each cell compares 15 opens per build across three independent sessions
on the same emulator and board images. The unprofiled release client timed
session setup and the handshake after TCP connected. Cold opens included
engine loading and trust setup. The client verified the certificate and
hostname against the same eight roots and checked the encrypted reply
outside the timer. OpenSSL confirmed P-256, `TLS_AES_256_GCM_SHA384`, one
ClientHello and the expected session reuse on all 180 connections.
We rechecked the six baseline session databases, logs and binary hashes
from the [HMAC-SHA384 study](../2026-12-10-arm-hkdf-sha384) and collected
90 new opens.
[Samples](handshake-samples.csv) · [Ranges](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Setup and hashes](handshake-metadata.json)

## Native costs and validation

Both XScale models gave the same counts. The table shows aligned requests.
Counts cover the ARM image and exclude 68K request preparation and Palm
traps. Stack figures are peak bytes reserved by the entire native call.

| Operation | Instructions | Peak stack |
| --- | ---: | ---: |
| SHA-384 or SHA-512, one block | 11,411 → 8,428 | 592 → 376 B |
| SHA-384 or SHA-512, four blocks | 43,481 → 32,254 | 592 → 376 B |
| HMAC-SHA384, 48-byte key and message | 44,642 → 33,214 | 936 → 720 B |

Across offsets 0–3, the transform used 24.8–26.1% fewer instructions.
The eight short HMAC cases used 25.0–25.6% fewer instructions. The
probe compared all eight chaining words across builds and verified
digests and tags with Python. On each XScale model a separate sweep
checked all 57,792 supported HMAC key length, message length and offset
combinations against Python's HMAC.
[Instructions](instructions.csv) · [Stack](stack.csv)

## Reproduction

Run `make check` and `make -C library test-arm` with the project's Unicorn
environment. Save `library/build/palm/armc0001.bin` from `a7139e3` as
`baseline.bin` and run these commands from the optimized checkout.

```sh
study=library/bench/baselines/2026-12-10-arm-sha512
image=library/build/palm/armc0001.bin
python3 "$study/count-sha512.py" baseline.bin "$image"
python3 "$study/count-sha512.py" baseline.bin "$image" --stack
python3 "$study/check-sha512.py" "$image" library/build/palm/armlet.o \
  library/build/host/armlet_oracle.so
```

The last command uses `arm-none-eabi-objcopy` to locate the routine and
constants in the extracted image. It checks all 496 SHA-512 message lengths
that fit after padding, register preservation, stack guards and erasure
of the 192-byte workspace. It also compares 1,024 raw transform requests
per model against portable C on TI925T, PXA255 and PXA270.

For offline timings, apply [the benchmark patch](offline-sha512.patch)
in disposable copies of both builds. Run `make -C library test-prc benchmark-palm`
in each copy. Use the patched `library/bench/run-emulator.py` with the
matching benchmark and library PRCs, `--mips 100` and fresh copies of the
saved sessions in E2, TX, TX, E2 order per build. For the
[session comparison](../../README.md#comparing-published-versions), bind
the same unprofiled release client to each library. Use eight roots,
`--group p256`, port 19443 and only `TLS_AES_256_GCM_SHA384` in the
server's OpenSSL `Ciphersuites` setting. Keep the fixture fixed across runs.
