# X25519 ladder profile on the Palm m515

Against commit `a76a8c0`, the optimized 68K build reduced the median warm full TLS 1.3 handshake from 7.51 s to 6.91 s at stock speed and from 470 ms to 430 ms at 16×. At stock speed the X25519 ladder saved 410 ms. The same field arithmetic also cut key-share generation by 170 ms.

| Warm connection, median | Stock baseline | Stock optimized | 16× baseline | 16× optimized |
| --- | ---: | ---: | ---: | ---: |
| X25519 ladder phase | 2.65 s | 2.24 s | 170 ms | 140 ms |
| X25519 agreement, including affine conversion | 2.88 s | 2.46 s | 180 ms | 150 ms |
| X25519 key-share generation | 1.16 s | 0.99 s | 70 ms | 60 ms |
| Live P-256 CertificateVerify | 2.79 s | 2.79 s | 170 ms | 170 ms |
| Full handshake | 7.51 s | 6.91 s | 470 ms | 430 ms |

Both builds used the same m515 CloudpilotEmu executable, Palm OS 4.1 saved session, benchmark PRC, eight-root trust store, and P-256 ECDSA leaf. Each build and speed ran five cold/warm pairs. The warm connection reused the trust context and performed a fresh key exchange and live signature verification. Server logs confirmed full TLS 1.3 with X25519, AES-128-GCM, and a single ClientHello for all 40 timed connections. Times exclude TCP setup. The stock warm sample ranges were 7.49–7.53 s before and 6.89–6.93 s after. At 16× they were 460–470 ms and 420–440 ms. The Palm timer resolves 10 ms. [Summary and ranges](summary.csv) · [Build and fixture hashes](metadata.json)

## Where the ladder spends time

One ladder performs four general field multiplications, four squares and one multiplication by the public peer coordinate per bit. The stock-speed m515 probe timed those batches over 255 bits. General multiplication accounted for the largest saving. Five independently checked inputs were timed for each batch with the timer outside the loop. The live ladder also performs additions, subtractions, multiplication by a curve constant and masked swaps. [Batch timings at both speeds](kernel-timings.csv)

| Batch, stock speed | Calls | Baseline | Optimized | Time saved |
| --- | ---: | ---: | ---: | ---: |
| General field multiplication | 1,020 | 1.35 s | 1.01 s | 340 ms |
| Field squaring | 1,020 | 880 ms | 810 ms | 70 ms |
| Multiply by public peer coordinate | 255 | 270 ms | 270 ms | 0 ms |

An instruction trace of the linked TLS engine over a complete RFC 7748 test agreement attributed 26.0% of baseline ladder instructions to the eight-word multiplication kernel, 19.8% to the squaring kernel, and 26.5% to Karatsuba differences and recombination together. Each instruction was charged to the symbol that executed it. [Baseline trace](baseline-ladder-instructions.csv) · [Optimized trace](candidate-ladder-instructions.csv)

The multiplication kernel now uses both products in a complementary pair. For adjacent left limbs `a` and `c` and a right limb `b`, it computes `a*b` and `c*(65535-b)`. Subtracting the latter and `c` from `c << 16` recovers `c*b`. The two 68000 multiplier source words still have sixteen set bits in total. A full field multiplication now executes 192 secret word multiplies in place of 384. It executes more ordinary instructions, which is why the m515 batch times are more informative than instruction counts alone. The Karatsuba difference and recombination now use fixed-length carry chains. The full 68K PRC shrank by 656 bytes, from 641,139 to 640,483. [Field instruction counts](field-instructions.csv)

## Verification and reproduction

The linked oracle passed 3,688 field cases and compared instruction and data-address traces across inputs for all five field operations. A separate check read the actual multiplier source registers and verified all 96 complementary pairs in a field multiply and 108 in a square. The host reference matched 402 public keys and 546 agreement outputs and acceptance checks. The standalone m515 probe checked native keys and shared secrets, noncanonical peer decoding and all-zero shared-secret rejection. The TLS hostname, bad CA and TLS 1.2 regression checks passed in every handshake run. `make check` and `make -C library profiles` passed.

Use the DragonBall handshake driver with one run at each clock and reuse the baseline fixture for the comparison. For the independent kernel timings, apply the benchmark patch to each revision, build `make -C library/bench key-exchange` and run the standalone key-exchange benchmark at each clock. The patch adds three timed, checksum-verified batches to that app. For the instruction breakdown, run `profile-ladder.py` with the linked TLS 1.3 ELF and the toolchain's `m68k-none-elf-nm` using a Python environment with Unicorn. [Handshake commands](../../README.md#dragonball-tls-13-handshakes) · [Standalone benchmark commands](../../README.md#dragonball-x25519-and-p-256-key-exchange) · [Kernel timing patch](ladder-batches.patch) · [Instruction profiler](profile-ladder.py)
