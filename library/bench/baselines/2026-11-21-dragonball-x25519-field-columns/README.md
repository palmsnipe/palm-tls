# X25519 field multiplication and squaring on the Palm m515

Against the P-256 CertificateVerify commit `b8c5350`, the new 68K build reduced the median warm full TLS 1.3 handshake from 6.42 s to 5.83 s at stock speed (9.2%) and from 400 ms to 360 ms at 16× (10.0%).

| Warm full handshake, median of five | Stock baseline | Stock optimized | 16× baseline | 16× optimized |
| --- | ---: | ---: | ---: | ---: |
| Full handshake | 6.42 s | 5.83 s | 400 ms | 360 ms |
| X25519 key-share generation | 980 ms | 830 ms | 60 ms | 50 ms |
| X25519 agreement, including affine conversion | 2.46 s | 2.03 s | 150 ms | 130 ms |
| X25519 ladder within agreement | 2.24 s | 1.85 s | 140 ms | 120 ms |
| Live P-256 CertificateVerify | 2.31 s | 2.30 s | 150 ms | 140 ms |

The stock handshake samples ranged from 6.40–6.45 s before and 5.82–5.86 s after. At 16× the ranges were 400–410 ms and 360–370 ms. The Palm timer resolves 10 ms. Each phase has its own median and each connection has a fresh key exchange and signature. [Summary and sample ranges](summary.csv) · [Stock samples and server logs](1x) · [16× samples and server logs](16x)

## Where the time went

X25519 agreement was the largest warm phase on the stock baseline. Its ladder calls four general field multiplications and four squares per bit for 255 bits. On a fixed RFC 7748 agreement, an instruction trace of the linked baseline attributed 36.9% of ladder instructions to the eight-limb multiplication kernel and 20.6% to its squaring counterpart. On the optimized build live P-256 CertificateVerify became the largest warm phase at 2.30 s, followed by X25519 agreement at 2.03 s. [Baseline instruction profile](baseline-ladder-instructions.csv) · [Optimized instruction profile](optimized-ladder-instructions.csv)

The multiplication kernel splits one operand into two 64-bit halves and accumulates two product columns in registers. It uses a multiplier word and its bitwise complement in consecutive word multiplies. One fixed-length subtraction recovers the exact 256-bit product. With this change alone the stock ladder took 2.07 s and the warm handshake took 6.17 s.

The squaring kernel pairs terms from adjacent output columns and pairs the four remaining terms that share the top limb. A full Karatsuba field square now executes 108 word multiplies, down from 216. All of them contribute to the result. Each pair still has exactly 16 set bits across its two source words, preserving the balance for the 68000's operand-dependent multiply timing. Field subtraction also uses a fixed 16-word borrow chain. The linked field multiply fell from 3,179 instructions to 2,130. Squaring uses 69 more instructions overall while halving the count of expensive word multiplies. The full 68K PRC grew by 890 bytes to 641,833 bytes. [Field instruction counts](field-instructions.csv) · [Build and fixture hashes](metadata.json)

The standalone m515 benchmark timed five checksum-verified batches per operation. At stock speed, 1,020 field multiplications fell from 1,010 ms to 840 ms, and 1,020 field squares fell from 810 ms to 630 ms. Together those batches saved 350 ms, compared with 390 ms saved across the live ladder. At 16× the multiplication batch fell from 60 ms to 50 ms and the squaring batch from 50 ms to 40 ms. [Field batch timings and ranges](kernel-timings.csv)

## Measurement and verification

The baseline TLS 1.3 ELF matched the optimized ELF from the preceding CertificateVerify benchmark byte for byte. Each build and clock ran five cold/warm pairs using the same CloudpilotEmu executable, m515 Palm OS 4.1 saved session, benchmark app, local eight-root trust fixture, and P-256 leaf. The warm handshake reused the trust context and issuer-signature cache. The server and client logs confirmed full TLS 1.3, X25519, AES-128-GCM, one ClientHello, and a live signature check per timed connection. Times exclude TCP setup. Cold totals in the CSV also include engine loading. Hostname, bad-CA and TLS 1.2 regression checks passed in every run.

The linked 68K field oracle passed 3,824 cases, including individual square cross terms and aliased outputs. Instruction and data-address traces matched across inputs for all five field operations. A separate check read the actual multiplier sources and confirmed 96 complementary pairs per field multiply and 54 per square. The linked TLS engine also matched the RFC reference for 32 agreement results, their acceptance flags and the corresponding blinded public keys. The host differential test passed 402 key-generation and 546 agreement checks. `make check` and `make -C library profiles` passed.

For reproduction, use the DragonBall TLS driver with the same fixture for each build and clock. To reconstruct the multiplication-only build, replace the baseline's 68K `MultiplyHalf` with the optimized routine. Run the linked ladder profiler on each TLS 1.3 ELF for the instruction breakdown. For the field batches, apply the existing benchmark patch to each revision, build the standalone key-exchange PRC and run it at each clock. [Handshake commands](../../README.md#dragonball-tls-13-handshakes) · [Linked ladder profiler](../2026-11-21-dragonball-x25519-ladder/profile-ladder.py) · [Field batch benchmark patch](../2026-11-21-dragonball-x25519-ladder/ladder-batches.patch) · [Standalone commands](../../README.md#dragonball-x25519-and-p-256-key-exchange)
