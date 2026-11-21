# P-256 field arithmetic on the Palm m515

Against `187a7be`, the native 68K field arithmetic saves 1.01 s on a stock-speed cold TLS 1.3 handshake and 540 ms on a warm full handshake. The baseline spent 6.61 s verifying two P-256 signatures on a cold connection. Of that, 4.25 s went to point doubling. On the optimized build those medians fell to 5.61 s and 3.46 s.

| m515 speed | Full handshake | Baseline | Optimized | Time saved |
| --- | --- | ---: | ---: | ---: |
| Stock | Cold | 12.21 s | 11.20 s | 1.01 s (8.3%) |
| Stock | Warm | 8.45 s | 7.91 s | 540 ms (6.4%) |
| 16× | Cold | 760 ms | 700 ms | 60 ms (7.9%) |
| 16× | Warm | 520 ms | 490 ms | 30 ms (5.8%) |

Each cell is the median of five full handshakes, timed after TCP connects. Cold totals include engine load and trust setup. Each total is calculated per connection before taking the median. Warm connections reuse the trust context and cached issuer signature check while performing fresh key agreement and live TLS signature verification. The Palm clock resolves 10 ms. [Medians and sample ranges](summary.csv)

At stock speed, warm `CertificateVerify` fell from 3.28 s to 2.76 s. X25519 agreement took 3.24 s on both builds, making it the largest remaining warm phase. The two P-256 signature checks together still dominate cold connections. [Stock baseline samples](1x/baseline/results.csv) · [Stock optimized samples](1x/candidate/results.csv) · [16× baseline samples](16x/baseline/results.csv) · [16× optimized samples](16x/candidate/results.csv)

## Implementation and checks

The shared P-256 field routines propagate carry and borrow through sixteen words using 68000 `ADDX.W` and `SUBX.W`. They use the sparse P-256 prime to correct the result in place on a fixed schedule. The public Montgomery reducer compares the result with the prime and skips subtraction when the result is already canonical. The change adds no heap allocation to the arithmetic. The full 68K install grows by 576 bytes, from 640,071 to 640,647 bytes.

On 32 identical input pairs, the linked 68000 field addition fell from 653 instructions to 205 and subtraction from 493 to 135. Public Montgomery multiplication fell from a median of 2,967.5 to 2,613 instructions and squaring from 2,725.5 to 2,381. These are instruction counts from Unicorn. The handshake times above were measured separately in CloudpilotEmu. [Instruction counts](field-instructions.csv)

The linked field oracle passed 3,192 cases covering arithmetic, aliasing, and reduction boundaries. The linked verifier passed 111 double-scalar vectors plus projective comparison edge cases. The key-generation and agreement oracles passed, including instruction and memory-address trace comparisons across secret inputs. `make check` and `make -C library profiles` passed.

## Setup

Both library builds ran against the same benchmark PRC, eight-root trust fixture, P-256 ECDSA leaf, CloudpilotEmu executable, and saved Palm OS 4.1 m515 state. The server confirmed ten full TLS 1.3 connections per build and speed, each using X25519, AES-128-GCM, and a single ClientHello. Hostname rejection, untrusted CA rejection, and the TLS 1.2 regression passed in all four runs. [Build and fixture hashes](metadata.json) · [Benchmark commands](../../README.md#dragonball-tls-13-handshakes)
