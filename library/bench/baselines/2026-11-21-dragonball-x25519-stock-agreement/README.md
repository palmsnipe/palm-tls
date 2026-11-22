# Stock m515 X25519 agreement against `93f7f9e`

The optimized build cut the median warm full TLS 1.3 handshake by **175 ms (3.7%)** and the cold full handshake by **180 ms (2.1%)**. Each median pools ten connections per case per build, across two independently initialized runs on the stock-speed Palm OS 4.1 m515 emulator.

| Median elapsed time | `93f7f9e` | Optimized |
| --- | ---: | ---: |
| Warm full handshake | 4.735 s | 4.56 s |
| Cold full handshake, including engine loading | 8.495 s | 8.315 s |
| Warm X25519 agreement | 2.02 s | 1.865 s |
| Ladder within agreement | 1.86 s | 1.70 s |
| Affine conversion within agreement | 0.16 s | 0.16 s |
| Warm X25519 key-share generation | 0.83 s | 0.80 s |
| Warm live P-256 CertificateVerify | 1.22 s | 1.215 s |

Warm samples ranged from 4.70–4.79 s on the baseline and 4.52–4.60 s on the optimized build. Cold samples ranged from 8.45–8.54 s and 8.29–8.36 s, respectively. The first comparison measured warm medians of 4.75 s and 4.57 s. The reverse-order repeat measured 4.52 s optimized and 4.73 s baseline. The Palm clock ticks every 10 ms. A ten-sample median can fall halfway between ticks. [Per-run and pooled results](summary.csv)

## Agreement profile

The baseline's eight-word multiplication and squaring kernels accounted for 27.3% and 26.3% of the instructions in the ladder phase. The row multiplier used for peer products and reduction accounted for another 16.1%, and combining Karatsuba products took 10.0%. On the same RFC 7748 fixture the complete multiply phase, including setup, fell from 5,434,768 to 4,567,341 instructions (16.0%). These are linked 68000 instruction counts. The table above uses elapsed time measured inside the emulated Palm. [Baseline trace](baseline-ladder-instructions.csv) · [Optimized trace](optimized-ladder-instructions.csv)

* Native kernels now write their exact intermediate products in big-endian order. The 68000 can then combine them with 32-bit carry and borrow instructions. Secret-operand multiplication and squaring still use complementary pairs of multiplier words. A field multiply fell from 2,130 to 1,849 instructions and a square from 1,986 to 1,816.
* The public peer coordinate now uses the same eight-word column multiplier as P-256 verification. Its field product fell from 2,686 to 1,489 instructions. The linked test checked every one of the 192 timing-sensitive word multiplier sources against the public peer coefficients while varying the secret operand. [Field instruction counts](field-instructions.csv)
* The ladder swaps the coordinates in fixed 32-bit chunks. X25519 clamping makes the last three scalar bits zero, so after the last masked transition the selected point needs just three doublings. The field-only intermediate build took 1.89 s for warm agreement and 4.57 s for the warm handshake. [Intermediate measurements](field-only/results.csv) · [RFC 7748, section 5](https://datatracker.ietf.org/doc/html/rfc7748#section-5)

The full 68K library PRC went from 641,513 to 641,417 bytes. The TLS 1.3 writable segment was 59,248 bytes in both builds.

## Measurement and verification

The baseline TLS 1.3 ELF matched the archived `93f7f9e` optimized ELF byte for byte. Each run started from the same saved session using the same CloudpilotEmu executable, benchmark app, local eight-root fixture, and P-256 leaf. The sequence was baseline, field-only, optimized, optimized repeat, baseline repeat. Each run contained five consecutive cold/warm pairs. Warm reused the trust context and cached issuer check, with fresh X25519 keys and a live CertificateVerify check. The application timer excludes TCP setup. Server logs confirmed full TLS 1.3, X25519, AES-128-GCM and one ClientHello for every timed connection. The client also passed hostname, bad-CA and TLS 1.2 checks in all five runs. [Build and fixture hashes](metadata.json) · [Handshake benchmark commands](../../README.md#dragonball-tls-13-handshakes)

The linked 68000 field oracle passed 3,824 cases, including aliasing and carry boundaries. Instruction and data-address traces matched across test inputs for all five field operations. The word-multiply check found 96 complementary source pairs per private multiply and 54 per square. The linked agreement checks covered 32 shared secrets, acceptance flags and blinded public keys, plus all four RFC vectors under three masks at the transition to the three doublings. The host differential oracle passed 402 key-generation and 546 agreement cases. The shared P-256 kernels passed 5,866 linked field cases and 150 verification vectors plus cache checks. `make check` and the standalone key-exchange PRC build passed.

For the instruction comparison, run the [linked ladder profiler](../2026-11-21-dragonball-x25519-ladder/profile-ladder.py) with `<tls13.elf> <m68k-none-elf-nm> --agreement-phase` on each build. This uses the same profiling boundaries as the Palm's ECDHE multiply timer.
