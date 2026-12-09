# X25519 key generation on the 68K Palm m515

The 68K TLS 1.3 client generated its initial X25519 key share about
235 ms sooner than `05ea6f3`. The median full handshake took 215 ms less
with a warm context and 240 ms less with a cold context. These are
stock-speed CloudpilotEmu measurements on a Palm OS 4.1 m515 session.
Physical DragonBall timing remains unmeasured.

| Median elapsed time | Baseline | Optimized | Reduction |
| --- | ---: | ---: | ---: |
| Warm key generation | 805 ms | 570 ms | 29.2% |
| Cold key generation | 800 ms | 565 ms | 29.4% |
| Warm full handshake | 4.545 s | 4.330 s | 4.7% |
| Cold full handshake | 8.310 s | 8.070 s | 2.9% |

Each build ran two fresh sessions of five cold/warm pairs. Each median
pools ten observations, so it can land halfway between 10 ms Palm clock
ticks. The warm ranges were 4.53–4.60 s before and 4.28–4.35 s after.
The cold ranges were 8.25–8.36 s and 8.03–8.11 s. Warm key agreement
changed little (1.865 → 1.860 s), while the median live P-256
CertificateVerify phase rose from 1.200 to 1.220 s. Each phase has
its own median. [Samples](live-samples.csv) · [Medians and ranges](live-summary.csv)

The client connected to the same local server with eight trust anchors
and a P-256 leaf. Cold runs purged the engine and context. Warm runs
reused the context and cached issuer check with fresh X25519 keys and
live signature verification. Timings include engine loading and exclude
TCP setup. The server confirmed full TLS 1.3, X25519, AES-128-GCM and
one ClientHello on every timed connection. Each session also checked
hostname and CA rejection and a successful TLS 1.2 connection.
[Server results](live-connections.csv) · [Build and fixture hashes](live-metadata.json)

## Fixed-base multiplication

The original six-tooth comb read all 64 points for each of 43 rows.
In the linked 68000 key generator, the intervals from the first table
load to the last accounted for 31.7% of executed instructions.

The new generator splits the scalar into three groups of five teeth.
Each tooth is 17 bits apart. Each row adds one point per group, with
one doubling between rows. The accumulator starts at the projectively
randomized identity, so the first row needs no doubling. The first two
additions in each row also compute the extended T coordinate for the
next addition. The third can omit T because doubling and conversion
only use X, Y and Z.

For the clamped scalar `k` and the [Edwards base point order
L](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1), set
`w = (k + 2^255 - 1 - L) / 2`. The numerator is even and fits in 256
bits. Reading bit `b[i]` of `w` as a coefficient of +1 or −1 gives

```
sum((2*b[i] - 1) * 2^i) = 2*w - (2^255 - 1) = k - L.
```

This yields the same base-point multiple as `k`. Complementing a
five-bit digit negates the corresponding point, so each group stores only
the 16 entries with positive top coefficient. The selector loads and masks
all 16 entries in 32-bit chunks, then applies the sign without indexing
by private data. Negation swaps Y+X with Y−X and negates 2dXY modulo
the field prime. The variable-base agreement ladder is unchanged.

## Linked 68000 profile

| Per public key | Baseline | Optimized |
| --- | ---: | ---: |
| Point doublings | 43 | 16 |
| Mixed additions | 43 | 51 |
| Field multiplications | 442 | 416 |
| Field squares | 426 | 318 |
| Table size | 6,144 B | 4,608 B |
| Table bytes read | 264,192 | 78,336 |
| Instructions between first and last loads, inclusive | 786,083 | 70,125 |
| Total instructions | 2,479,818 | 1,512,485 |
| Peak stack depth | 1,046 B | 1,046 B |
| TLS 1.3 writable segment | 59,248 B | 59,248 B |
| Full 68K PRC | 641,417 B | 640,233 B |

The linked key generator executed 39.0% fewer instructions. The profiler
counts each group scan separately, excluding setup and sign correction
from the scan interval. It checked that each pass read every table byte
exactly once and that all stored points obey the curve equation and
the Niels coordinate identities. Four scalar and blinding combinations
had identical instruction and data-address traces within each build.
These checks cannot establish constant-time execution on hardware.
[Profile and hashes](profile-summary.csv) · [Counts by function](profile-symbols.csv)

## Verification and reproduction

The independent Montgomery ladder checks the published
[RFC 7748 public keys](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1).
The host suite matched 504 key generations and 546 agreements, including
the acceptance flags. The linked profiler checked 198 blinded public keys
per build. The test scalars cover every signed digit in all three groups
and a carry into the top byte of the recoded scalar. The linked field tests
also passed 3,824 arithmetic cases and checked complementary multiplier
pairs and public peer operands.

Build both revisions separately and save each
`library/build/palm/68k/library-tls13.elf` as `baseline.elf` and
`candidate.elf`, respectively. From the repository root, with the Unicorn
test environment active and the cross-toolchain on the path, run

```sh
make check
make -C library/bench key-exchange
bench=library/bench/baselines/2026-12-09-dragonball-x25519-keygen
nm=$(command -v m68k-none-elf-nm)
python3 library/tests/x25519_field_68k_test.py candidate.elf "$nm" --baseline baseline.elf
python3 "$bench/profile-keygen.py" baseline.elf candidate.elf "$nm" --output library/build/bench/keygen
```

For the [handshake benchmark](../../README.md#dragonball-tls-13-handshakes),
use `--group x25519 --dragonball-overclock 1 --runs 2` for both builds.
Reuse the same fixture, port and m515 session. PRC creation timestamps
can differ between builds. Independent rebuilds reproduced every resource
of the measured libraries and both stripped TLS 1.3 executables.
