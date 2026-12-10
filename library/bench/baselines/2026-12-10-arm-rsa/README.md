# ARM multiplication and RSA certificate verification

The baseline is `bbddc3c`, the ARM SHA-384 and SHA-512 update. Both builds
used the same 68K bridge and ARMv4T target. Only `armc:1` changed in the
Full ARM PRC. The native image grew from 50,484 to 50,572 bytes and the
PRC from 700,651 to 700,739 bytes.

## TLS 1.3 session opens

Both fixtures used an RSA-2048 issuer, eight trust anchors, P-256 ECDHE
and `TLS_AES_256_GCM_SHA384`. The P-256 server key exercised RSA verification
of the certificate and ECDSA for the handshake signature. The RSA-2048 server
key also exercised RSA-PSS for the handshake signature. Times are medians
on CloudpilotEmu at 100 MIPS. Physical XScale timings remain unmeasured.

| Server key | Session | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | --- | ---: | ---: |
| P-256 | Cold full | 590 → 570 ms | 590 → 570 ms |
| P-256 | Warm full | 500 → 480 ms | 500 → 480 ms |
| P-256 | Resumed | 90 → 100 ms | 100 → 100 ms |
| RSA-2048 | Cold full | 940 → 900 ms | 940 → 910 ms |
| RSA-2048 | Warm full | 850 → 810 ms | 850 → 810 ms |
| RSA-2048 | Resumed | 90 → 100 ms | 100 → 100 ms |

Each P-256 cell compares 15 opens per build across three fresh sessions.
The supplemental RSA-2048 comparison used five opens in one session per
build and board. Resumption skips certificate verification. Its means
changed by at most 4 ms in either direction, and the E2 median increased
by one 10 ms clock tick.

The unprofiled release client timed each open after TCP connected through
handshake completion. Cold opens included engine loading and trust setup.
The client checked the server certificate and hostname. It sent and
verified the application exchange outside the timer. OpenSSL confirmed
the expected key share, cipher, one ClientHello, signature scheme and
resumption state for all 240 connections.
[Samples](handshake-samples.csv) · [Means and ranges](handshake-summary.csv) ·
[Changes](handshake-comparison.csv) · [Fixtures and hashes](handshake-metadata.json)

## Offline Palm timings

Each operation used one `PceNativeCall` with preloaded inputs. Command 0
handles generic products, including two 2048-bit operands. Command 11
handles wider products and selected P-384 operations. Command 12 reduces
the full product modulo a normalized odd modulus in Montgomery form.
The 384-bit cases measure individual operations used by the public
P-384 verifier.

| Operation | E2 median (µs) | Time saved | TX median (µs) | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Generic multiply, 256 bits | 34.790 → 21.973 | 36.8% | 35.400 → 22.278 | 37.1% |
| Generic multiply, 384 bits | 56.152 → 28.076 | 50.0% | 56.152 → 28.076 | 50.0% |
| Generic multiply, 2048 bits | 1015.625 → 234.375 | 76.9% | 1015.625 → 249.023 | 75.5% |
| Wide multiply, 384 bits | 34.180 → 28.687 | 16.1% | 34.180 → 29.297 | 14.3% |
| Wide multiply, 4096 bits | 1406.250 → 800.781 | 43.1% | 1406.250 → 859.375 | 38.9% |
| Reduction, 384 bits | 36.621 → 31.738 | 13.3% | 36.621 → 31.738 | 13.3% |
| Reduction, 2048 bits | 410.156 → 253.906 | 38.1% | 410.156 → 263.672 | 35.7% |
| Reduction, 4096 bits | 1445.313 → 820.313 | 43.2% | 1445.313 → 898.438 | 37.8% |

Each median pools ten timed batches, five from each of two sessions.
Every invocation checked the result length and every batch checked the
digits. Both 16 KiB timing controls had to fall within 5% of the historical
reference. The second TX candidate session measured AES-GCM decryption
6.33% high. Its repeat passed at 12,500 µs. The table uses the repeat.
[320 batches](offline-samples.csv) · [Run medians](offline-comparison.csv) ·
[All controls](offline-controls.csv) · [Excluded session](offline-excluded.csv) ·
[Setup and hashes](offline-metadata.json)

## Native implementation and costs

The [multiplier](../../../arm/multiply.c) decodes each 16-bit digit once.
The shorter operand supplies one 32-bit multiplier per row. Each of its
words occupies the slot that receives the carry after the row consumes
it. The same four-word ARMv4T loop serves both multiplication commands
and Montgomery reduction. The loop adds the incoming carry to the
existing word and retains the overflow bit before `UMLAL`. For radix
`B = 2^32`, the largest sum is `(B-1)^2 + 2(B-1) = B^2-1`.

Both XScale models had identical native instruction counts and peak
stack reservations. Stack use depends on the checked input lengths.
The largest generic workspace tested, 255 by 8 digits, reserved 1,276
bytes. The largest measured reservation across these commands fell
from 2,248 to 1,788 bytes.

| Operation | Instructions | Peak stack |
| --- | ---: | ---: |
| Generic multiply, 256 bits | 2,336 → 1,064 | 720 → 332 B |
| Generic multiply, 2048 bits | 100,168 → 22,400 | 720 → 1,004 B |
| Wide multiply, 4096 bits | 140,503 → 78,835 | 2,248 → 1,788 B |
| Reduction, 2048 bits | 39,085 → 23,960 | 1,736 → 1,004 B |
| Reduction, 4096 bits | 142,030 → 81,036 | 1,736 → 1,772 B |

[Instructions and alignment cases](instructions.csv) · [Stack probes](stack.csv)

## Reproduction

Save the Full ARM PRC and `library/build/palm/armc0001.bin` from `bbddc3c`.
Run `make check` and `make -C library test-arm` on the optimized checkout.
From the repository root in the project's Unicorn environment, run

```sh
study=library/bench/baselines/2026-12-10-arm-rsa
image=library/build/palm/armc0001.bin
python3 "$study/count-rsa.py" baseline.bin "$image"
python3 "$study/count-rsa.py" baseline.bin "$image" --stack
for cpu in ti925t pxa255 pxa270; do
  python3 "$study/check-products.py" "$image" "$cpu" --object library/build/palm/armlet.o
done
```

The last probe uses `arm-none-eabi-objcopy` to locate the row routine.
It checks 384 register, guard and carry cases per CPU and all 65,536
generic digit-count pairs. Python supplies the exact result for the
34,908 valid pairs. All 30,628 oversized pairs must leave the request
unchanged and return an error.

For offline measurements, apply [the benchmark patch](offline-rsa.patch)
in disposable copies of both revisions. Run `make -C library test-prc benchmark-palm`
in each and use the patched `library/bench/run-emulator.py` with matching
benchmark and library PRCs, `--mips 100` and fresh sessions in E2, TX, TX,
E2 order for each build.

For [TLS testing](reproduce-rsa.py), supply the local emulator and saved
board sessions. The script applies the [fixture patch](rsa-fixture.patch)
to a private server copy and creates fresh test keys under the new output
directory. Keep that directory private.

```sh
python3 "$study/reproduce-rsa.py" --baseline baseline.prc \
  --candidate library/build/palm/PalmTLSArm.prc --emulator "$CP_UARM" \
  --e2 "$E2_SESSION" --tx "$TX_SESSION" --output library/build/bench/rsa-repeat
```
