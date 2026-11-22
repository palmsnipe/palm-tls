# P-256 CertificateVerify with a repeated server key on the Palm m515

Against the X25519 field optimization commit `80d8a0a`, the new 68K verifier saved 960 ms on a live signature and 980 ms on a warm full TLS 1.3 handshake at stock speed. At 16× it saved 60 ms on both. A cold connection pays to prepare the public-key table. At both clocks, the first warm connection recovered the cold setup cost.

| Median of five connections | Stock baseline | Stock optimized | 16× baseline | 16× optimized |
| --- | ---: | ---: | ---: | ---: |
| Warm full handshake | 5.85 s | 4.87 s | 360 ms | 300 ms |
| Warm live CertificateVerify | 2.31 s | 1.35 s | 140 ms | 80 ms |
| Cold full handshake, including engine loading | 8.62 s | 9.05 s | 540 ms | 570 ms |
| Cold live CertificateVerify | 2.31 s | 2.51 s | 140 ms | 150 ms |

The stock warm handshake improved by 16.8%, with a baseline range of 5.83–5.86 s and an optimized range of 4.85–4.90 s. At 16× the baseline ranged from 360–370 ms and all five optimized warm handshakes measured 300 ms. The Palm timer resolves 10 ms. The cold handshake also checks the issuer signature, so it prepares tables for two different keys. [Medians, ranges and call counts](summary.csv) · [Stock samples and server logs](1x) · [16× samples and server logs](16x)

## What changed in verification

On the stock baseline, point doubling consumed 1.39 s of the 2.31 s live check. A valid repeated key now supplies four precomputed bases, separated by 64 doublings, and their triples. The verifier splits the public peer scalar into four 64-bit parts, recodes them into signed digits and processes the four streams together. The generator contribution uses the existing fixed-base comb table. The online loop has at most 64 doublings. The tradeoff is more point additions.

| Warm signature operations, stock median | Baseline | Optimized |
| --- | ---: | ---: |
| Online point doubling | 256 calls, 1.39 s | 64 calls, 330 ms |
| Point addition | 76 calls, 600 ms | 110 calls, 890 ms |
| Peer table preparation or lookup | 190 ms | Below one 10 ms tick |

The full verification still checks the curve point and the signature against the fresh transcript. A single 512-byte table in the loaded 68K engine holds public coordinates. Both coordinates must match, and a replacement key is published only after a successful verification. A different key incurs setup again. The full 68K PRC shrank from 641,833 to 640,361 bytes, while the loaded TLS 1.3 engine's writable segment grew by exactly 512 bytes. [Build and fixture hashes](metadata.json)

Preparing the table on a miss requires two batches of conversions to affine coordinates. The first prototype used wolfSSL inversion and measured 9.21 s per stock cold handshake. Native binary extended GCD brought that to 9.05 s. It operates only on public coordinates and returns the inverse directly in Montgomery form. The intermediate build is labeled `split-only` in the raw results. X25519 agreement took 2.03 s on both stock warm builds and is again the largest warm phase.

## Measurement and verification

Each build and speed ran five cold/warm pairs using the same CloudpilotEmu m515 executable, Palm OS 4.1 saved session, benchmark PRC, local eight-root trust fixture, and P-256 leaf. The baseline TLS 1.3 ELF matched the optimized ELF from the preceding X25519 benchmark byte for byte. The server confirmed full TLS 1.3 with X25519, AES-128-GCM and one ClientHello for every timed connection. Each warm connection reused the trust context, performed fresh key agreement and recorded one live signature verification. The application timer excludes TCP setup. Hostname, bad-CA and TLS 1.2 regression checks passed in each run.

An independent instruction trace ran the linked verifier on the same public double-scalar input in both builds. It counted 5,660,083 instructions on the baseline, 5,934,772 for a first key on the optimized build, and 2,969,324 after a different valid signature had primed the same key. These counts cover the native double-scalar operation. The elapsed times above cover live TLS on CloudpilotEmu. [Baseline trace](baseline-instructions.csv) · [First-key trace](optimized-first-instructions.csv) · [Repeated-key trace](optimized-repeat-instructions.csv)

The linked 68K tests passed 3,623 field cases and 150 double-scalar vectors, plus checks for projective comparison, key replacement, and rejection of invalid signatures and points. Coverage includes carries at the 64-bit boundaries, opposite keys with the same X coordinate, cache hits with a bad signature, and zero inputs to batch inversion. Fixed-base key generation and variable-base agreement also passed their private-input instruction and data-address trace comparisons. `make check` and `make -C library profiles` passed.

To reproduce the measurements, run the DragonBall handshake driver at stock speed and 16× using the same fixture for each PRC. For the linked instruction trace, run `profile-verify.py <tls13.elf> <m68k-none-elf-nm>` once with a fresh verifier and again with `--warm`. [Handshake driver and commands](../../README.md#dragonball-tls-13-handshakes) · [Verifier profiler](../2026-11-21-dragonball-live-certverify/profile-verify.py)
