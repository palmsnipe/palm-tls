# X25519 shared secrets on the 68K Palm m515

The 68K TLS 1.3 client computed the shared secret in a median 1.770 s
on a stock-speed CloudpilotEmu m515 running Palm OS 4.1. That saved
90 ms with a warm context and 100 ms with a cold context relative to
`78c6ec4`. All 20 optimized agreements took 1.76–1.77 s. The 20 baseline
agreements took 1.86–1.87 s. Physical DragonBall timing remains unmeasured.

| Median elapsed time | Baseline | Optimized | Reduction |
| --- | ---: | ---: | ---: |
| Warm agreement | 1.860 s | 1.770 s | 4.8% |
| Cold agreement | 1.870 s | 1.770 s | 5.3% |
| Warm key generation | 570 ms | 540 ms | 5.3% |
| Cold key generation | 565 ms | 545 ms | 3.5% |
| Warm full handshake | 4.330 s | 4.195 s | 3.1% |
| Cold full handshake | 8.070 s | 7.955 s | 1.4% |

The warm ladder phase fell from 1,700 to 1,615 ms and affine conversion
from 160 to 150 ms. The key generator shares the field arithmetic with
the ladder. Each phase has its own median, so the changes need not sum
to the end-to-end improvement. [Samples](live-samples.csv) ·
[Per-run and pooled results](live-summary.csv)

## Handshake measurements

We re-extracted the two optimized sessions from the
[key generation comparison](../2026-12-09-dragonball-x25519-keygen)
as the baseline and ran two fresh sessions with the new library. Each
session alternated five cold and five warm full handshakes. Each median
pools ten observations and can fall halfway between 10 ms Palm ticks.
Times include engine loading and exclude TCP setup.

Cold runs purged the engine and context. Warm runs reused the trust
context and cached issuer check. Every timed connection used fresh
X25519 keys, a live P-256 CertificateVerify, TLS_AES_128_GCM_SHA256
and a single ClientHello. The same server fixture and eight trust
anchors served both builds. Each session also passed hostname and CA
rejection checks and a TLS 1.2 control. Isolated rebuilds reproduced
every PRC resource and both stripped TLS 1.3 executables.
[Server records](live-connections.csv) · [Build and fixture hashes](live-metadata.json)

## Field arithmetic

The baseline spent 90.3% of agreement instructions in the Montgomery
ladder. Squaring alone called the 128-bit square kernel 3,804 times
across the ladder and affine conversion.

* Each pair of square columns starts with its first product. The seven
  correction terms and four edge products are unrolled. The last carry
  goes directly into the stored square of the top limb.
* Karatsuba half differences use four 32-bit register pairs of limbs.
  The final borrow supplies both the sign mask and the carry for taking
  the magnitude. Product reduction passes the low-word carry through
  the 68000 extend flag to the next column.
* Each doubling computes `AA + 121665*E` in one pass. Multiplying by
  56,129 and adding the previous limb accounts for the two terms of
  `121665 = 56129 + 2^16`. If folding the final carry wraps, the residue
  is below `121665*38`, so the last correction fits in two limbs.

## Linked 68000 profile

| Metric | Baseline | Optimized |
| --- | ---: | ---: |
| Field square, instructions | 1,816 | 1,422 |
| Private field product, instructions | 1,849 | 1,759 |
| Public peer product, instructions | 1,489 | 1,399 |
| Ladder, instructions | 4,567,341 | 3,968,880 |
| Affine conversion, instructions | 485,970 | 384,814 |
| Entire agreement, instructions | 5,055,207 | 4,355,590 |
| Word multiplies per agreement | 429,891 | 429,891 |
| Agreement peak stack | 836 B | 836 B |
| Key generation, instructions | 1,512,485 | 1,349,753 |
| Key generation peak stack | 1,046 B | 1,046 B |
| TLS 1.3 writable segment | 59,248 B | 59,248 B |
| Full 68K library | 640,233 B | 640,351 B |

Unicorn counted 13.8% fewer instructions for agreement. The number of
word multiplies stayed the same. Instruction counts give each operation
equal weight, while elapsed time depends on the cost of each operation.
[Profile and hashes](profile-summary.csv) · [Counts by function](profile-symbols.csv)

## Verification and reproduction

Both linked builds matched 240 agreements, including 30 all-zero
rejections, and 198 blinded key generations. With a fixed peer, varying
the private scalar, swap mask or projective scale independently produced
identical instruction and data-address traces within each build. The
4,281 linked arithmetic tests include 457 doublings and a final correction
that carries into the second limb. The operand checks cover the 96
complementary multiplier pairs per private product, 54 per square,
the public peer coefficients and the constant operands in reduction and
doubling. These checks cannot establish constant-time execution on hardware.

Save each build's `library/build/palm/68k/library-tls13.elf` as
`baseline.elf` and `candidate.elf`, respectively. From the optimized tree
with the Unicorn test environment active and the toolchain on the path, run

```sh
make check
make -C library/bench key-exchange
bench=library/bench/baselines/2026-12-09-dragonball-x25519-agreement
nm=$(command -v m68k-none-elf-nm)
python3 library/tests/x25519_field_68k_test.py candidate.elf "$nm" --baseline baseline.elf
python3 "$bench/profile-agreement.py" baseline.elf candidate.elf "$nm" --output library/build/bench/agreement
```

For the [handshake benchmark](../../README.md#dragonball-tls-13-handshakes),
pass `--group x25519 --dragonball-overclock 1 --runs 2` for both builds.
Reuse the same fixture, port and saved m515 session.
