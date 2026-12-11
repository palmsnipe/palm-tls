# 68K X25519 shared secrets on the Palm m515

Median X25519 agreement fell from 1,560 to 1,450 ms (7.1%) against
`d5a5202` in the standalone benchmark. CloudpilotEmu ran Palm OS 4.1 at
1× DragonBall speed. The guest clock ticks every 10 ms. These measurements
cover emulation only.

## Standalone operations

| Operation | Baseline median | Candidate median | Baseline range | Candidate range |
| --- | ---: | ---: | ---: | ---: |
| Shared secret | 1,560 ms | 1,450 ms | 1,550–1,560 ms | 1,450–1,460 ms |
| Public-key generation | 480 ms | 440 ms | 480–490 ms | 440 ms throughout |

The standalone Palm app links the production X25519 and multiplication
objects. Both runs used the same driver and five blinded fixtures per
operation. The app checks all 32 output bytes against one RFC 7748 vector
and four independent Node crypto vectors. It also checks a noncanonical
peer and rejection of a low-order input. The timer excludes random number
generation and TLS processing.
[Individual samples](direct-samples.csv) · [Build and fixture hashes](direct-provenance.json)

## Full handshakes

| Median time | Samples per build | `d5a5202` | Candidate | Time saved |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.3 X25519 agreement, cold | 10 | 1,560 ms | 1,460 ms | 6.4% |
| TLS 1.3 X25519 agreement, repeat | 10 | 1,560 ms | 1,460 ms | 6.4% |
| TLS 1.3 full open, cold | 10 | 6,475 ms | 6,350 ms | 1.9% |
| TLS 1.3 full open, repeat | 10 | 3,360 ms | 3,230 ms | 3.9% |
| TLS 1.2 P-256 full open, cold | 6 | 7,200 ms | 7,015 ms | 2.6% |
| TLS 1.2 P-256 full open, repeat | 6 | 5,335 ms | 5,130 ms | 3.8% |

The X25519 ladder accounted for most of the agreement savings. Its
median fell from 1,440 to 1,340 ms cold and from 1,440 to 1,335 ms on
repeat. The median for converting the result to an affine coordinate
stayed at 120 ms. The TLS 1.3 key share fell from 480 to 450 ms on repeat.
All 20 candidate agreements took 1,450–1,460 ms, within one guest clock
tick of the standalone median. Each phase has its own median.

We re-extracted the two baseline sessions from the
[preceding comparison](../2026-12-10-dragonball-ghash-p256). Every resource
matched the Full 68K library rebuilt at `d5a5202`. Only the Palm database
timestamps differed. Two fresh sessions ran the candidate with the same
starting image, benchmark app, eight trust anchors and local OpenSSL server.

Each cold open follows a cache purge. Repeat opens keep the engine loaded
and TLS 1.3 reuses its trust context. Every timed connection verified
the hostname and trust chain, performed a full handshake with fresh keys
and exchanged encrypted application data. Open times include engine load
and handshake, excluding TCP setup and the subsequent application I/O.
All 64 opens negotiated AES-128-GCM. The four sessions also rejected
four wrong hostnames and four untrusted issuers on TLS 1.3.
[Individual samples](samples.csv) · [Medians and ranges](summary.csv) ·
[Phase comparisons](comparison.csv) · [Server checks](connections.csv) ·
[Handshake inputs and hashes](provenance.json)

## Computation and memory

Each agreement calls the 128-bit private multiplier 3,078 times. Its three
64-bit products now load the input words once, keep the correction in
registers and combine the two rows with a three-longword subtraction.
Each pair of 68000 word multiplications still uses complementary source
words. The number of word multiplies per agreement stayed at 357,819.

X25519 also reduces 2,547 products and squares per agreement. The reducer
computes the top column of `low + 38 × high` first. It folds the bits
above bit 254 into the bottom column using `2^255 ≡ 19 (mod p)`.
This leaves at most 32,767 in the top word and room for the incoming
carry of up to 39. The old second carry pass is unnecessary.

| Linked TLS 1.3 agreement | Baseline | Candidate |
| --- | ---: | ---: |
| Montgomery ladder instructions | 3,792,467 | 3,594,759 |
| Affine conversion instructions | 333,528 | 320,672 |
| Total instructions | 4,127,891 | 3,917,327 |
| Data accesses | 2,036,007 | 1,618,470 |
| Peak stack relative to entry | 960 B | 944 B |

Unicorn counted instructions and data accesses on one blinded RFC 7748
fixture. The [per-function counts](profile-symbols.csv) and
[whole-operation profiles](profile-summary.csv) include the final inversion.
The [field counts](field-instructions.csv) use 32 matching input pairs.
P-256 uses the same private multiplier. Its linked agreement used
5,937,568 instructions, down from 6,098,848, and 3,004 bytes of stack,
down from 3,020. [P-256 profile](p256-stack.csv)

The Full 68K PRC shrank from 647,489 to 647,161 bytes. Modern also shrank
by 328 bytes and TLS 1.3 Only by 172 bytes. The TLS 1.1 engine and all
resources in the four ARM libraries remained byte-for-byte identical.

## Verification and reproduction

`make check` passed. The linked X25519 tests passed 11,328 field cases,
including 6,000 exact private products and 595 full-width reductions.
The source checks covered 72 complementary multiply pairs per private
product, 45 per square, all 192 public peer coefficients and the fixed
reduction factors. Both builds matched the reference on 198 blinded
public keys and 240 agreements, including 30 expected rejections.
Four private-input fixtures per operation produced identical ordered
instruction and data-address traces within each build. Those observations
cover the tested inputs. They do not establish constant-time behavior for
the entire TLS engine.

The linked P-256 tests passed 9,412 field and point cases in TLS 1.2 and
10,509 in TLS 1.3. Both engines passed 355 generator cases, 66 agreements,
six expected rejections, 222 double-scalar cases and verification cache
checks.

Build both revisions with `make check`. Save each `library/build/palm`
directory, including the 68K ELFs and production objects. Follow the
[standalone build, emulator and profile commands](../2026-12-09-dragonball-x25519-squares/README.md#reproduction)
with `d5a5202` as the baseline and a new output directory. Run the
[dual-protocol handshake runner](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice with the two Full 68K libraries. Use separate output directories
and point `REUSE_FIXTURE` at the first fixture for the second run. Pool
individual samples by build, protocol and cache state before taking medians.
