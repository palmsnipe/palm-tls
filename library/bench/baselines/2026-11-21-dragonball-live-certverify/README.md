# Live P-256 CertificateVerify on the Palm m515

Against the X25519 ladder commit `fe4e4ef`, the optimized 68K verifier saved 530 ms per live signature and 520 ms per warm full TLS 1.3 handshake at stock speed. At 16× both medians fell by 30 ms.

| Warm connection, median of five | Stock baseline | Stock optimized | Time saved | 16× baseline | 16× optimized | Time saved |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Full handshake | 6.92 s | 6.40 s | 7.5% | 430 ms | 400 ms | 7.0% |
| Live CertificateVerify | 2.80 s | 2.27 s | 18.9% | 170 ms | 140 ms | 17.6% |

At stock speed the warm handshakes ranged from 6.89–6.95 s before and 6.38–6.40 s after. At 16× the baseline ranged from 430–440 ms and all five optimized handshakes took 400 ms. The Palm timer resolves 10 ms, so one tick has a visible effect on the 16× percentages. [Medians and ranges](summary.csv)

## Where verification time went

The warm connection reuses the trust context and cached issuer signature. It verifies the server's fresh P-256 handshake signature each time. Each warm sample recorded one live verification, one peer-table build and one cached issuer check. The issuer check took a median of 10 ms at stock speed in both builds.

| Warm signature operations, stock median | Baseline | Optimized |
| --- | ---: | ---: |
| Point doubling | 1.72 s | 1.39 s |
| Point addition | 740 ms | 580 ms |
| Peer-table construction | 220 ms | 190 ms |

Point doubling was the largest measured phase. To identify work shared by doubling and addition, we traced the linked double-scalar verifier on one deterministic full-width input. Montgomery reduction accounted for 24.5% of baseline instructions, Karatsuba recombination for 18.2%, and the Karatsuba half-difference for 8.0%. The trace counted instructions in the routine executing them. The elapsed times above came from separate live TLS runs in CloudpilotEmu. [Baseline instruction profile](baseline-instructions.csv) · [Optimized instruction profile](candidate-instructions.csv)

The public-field reducer now cancels two 16-bit limbs per round using 68000 longword arithmetic. Karatsuba recombination uses native carry chains. An intermediate build with those field changes alone brought stock live verification to 2.36 s and the warm handshake to 6.48 s. The final build uses a scaled Jacobian doubling formula with fewer modular additions, and specializes field addition and subtraction for public coordinates. This brought the same measurements to 2.27 s and 6.40 s. The linked verifier executed 5.66 million instructions on the fixed vector, down from 9.03 million. The final full-profile 68K PRC grew by 460 bytes, from 640,483 to 640,943. [Field instruction counts](field-instructions.csv) · [Build and fixture hashes](metadata.json)

## Measurement and verification

Each build and speed ran five cold/warm pairs on the same CloudpilotEmu m515, Palm OS 4.1 saved session, benchmark PRC, eight-root trust fixture and P-256 leaf. The baseline TLS 1.3 ELF matched the optimized ELF from the preceding X25519 benchmark byte for byte. The application timer excludes TCP setup. Cold totals in the summary include engine loading. The server confirmed full TLS 1.3 with X25519, AES-128-GCM and one ClientHello on every timed connection. Hostname, bad-CA and TLS 1.2 checks passed in each run. [Stock samples and server logs](1x) · [16× samples and server logs](16x)

The linked 68000 checks passed 3,476 field cases and 115 double-scalar vectors plus projective comparison edge cases. The field tests include 512-bit products, carry boundaries and output guards. The doubling tests cover odd residues on both sides of the carry when adding the prime before halving. The private fixed-base and variable-base checks also passed, including comparisons of instruction and data-address traces across secret inputs. `make check` and `make -C library profiles` passed.

To reproduce the elapsed times, build the baseline and candidate 68K PRCs, run the DragonBall TLS handshake benchmark at each speed using the same fixtures, and read the warm `certificate_verify` signature source. For instruction counts, run `profile-verify.py <tls13.elf> <m68k-none-elf-nm>` with Python and Unicorn for each build. [Handshake driver and commands](../../README.md#dragonball-tls-13-handshakes) · [Linked verifier profiler](profile-verify.py)
