# X25519 agreement in warm TLS handshakes on the Palm m515

Against a fresh measurement of `6c6ae92`, the optimized build saves 450 ms per warm full TLS 1.3 handshake at stock speed and 30 ms at 16×. The largest saving comes from X25519 agreement. At stock speed the Montgomery ladder fell from 2.99 s to 2.65 s, and conversion of the result to the shared secret fell from 250 ms to 230 ms.

| Warm full TLS 1.3 | Stock baseline | Stock optimized | Time saved | 16× baseline | 16× optimized | Time saved |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| X25519 agreement | 3.24 s | 2.89 s | 10.8% | 200 ms | 180 ms | 10.0% |
| X25519 key-share generation | 1.23 s | 1.16 s | 5.7% | 80 ms | 70 ms | 12.5% |
| Full handshake | 7.95 s | 7.50 s | 5.7% | 500 ms | 470 ms | 6.0% |

The warm handshake ranges were 7.92–7.98 s before and 7.45–7.52 s after at stock speed, and 490–500 ms before and 460–480 ms after at 16×. Each entry is a separate median of five samples. The 100 Hz Palm clock resolves 10 ms. [Medians and sample ranges](summary.csv)

## Measurement

Both library builds ran with the same benchmark PRC and fresh copies of the same Palm OS 4.1 m515 CloudpilotEmu session. Each build and speed ran five cold/warm pairs against the same eight-root trust store and P-256 ECDSA leaf. Warm samples reused the trust context, generated a new X25519 key share, computed a fresh shared secret, and verified the live TLS signature. The server confirmed full TLS 1.3, X25519, AES-128-GCM and one ClientHello for all 40 timed connections. Timing starts after TCP setup and ends when TLS can carry application data. Hostname and CA rejection and the TLS 1.2 handshake regression passed in all four runs. [Build and fixture hashes](metadata.json)

Raw measurements are available for the [stock baseline](1x/baseline/results.csv), [stock optimized build](1x/candidate/results.csv), [16× baseline](16x/baseline/results.csv), and [16× optimized build](16x/candidate/results.csv). Each directory also contains the corresponding server log. [Benchmark commands](../../README.md#dragonball-tls-13-handshakes)

## Arithmetic and checks

Each ladder step multiplies by the public peer coordinate. A 68000 routine now multiplies sixteen limbs by one public word and accumulates a row of the product. The same routine folds the high half of a product back into the field using the public factor 38. The multiplier's timing-sensitive source operand is always public. Field addition and subtraction use the native carry instructions shared with P-256. When a final correction wraps, its bound lets the routine finish in the low limb. The arithmetic adds no heap allocations. The full 68K library grew by 492 bytes, from 640,647 to 641,139 bytes.

In the linked 68000 code, one multiplication by the peer coordinate fell from 6,344 instructions to 2,686. Field addition fell from 492 instructions to 138 and subtraction from 589 to 293. The linked X25519 oracle passed 3,688 field cases, including aliasing and carry boundaries. Instruction and data-address traces matched across the tested inputs for all five field operations. The host reference ladder matched 402 public keys and 546 agreement outputs and acceptance checks. The linked P-256 field regression, `make check`, and `make -C library profiles` also passed. [Instruction counts](field-instructions.csv)

The standalone m515 suite at 16× also checked five native X25519 shared secrets, noncanonical peer decoding, and rejection of an all-zero shared secret. All five native agreements took 180 ms. [Standalone check](16x/candidate/key-exchange.csv)
