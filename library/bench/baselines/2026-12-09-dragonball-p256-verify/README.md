# P-256 signature verification on the 68K Palm m515

Compared with `7b524a5`, the TLS 1.3 client saved a median 520 ms on a
cold full handshake and 195 ms on a warm one. These are measurements
on a stock-speed CloudpilotEmu m515 running Palm OS 4.1. Physical
DragonBall hardware timing remains unmeasured.

| Median elapsed time | Baseline | Optimized | Reduction |
| --- | ---: | ---: | ---: |
| Cold full handshake | 7.955 s | 7.435 s | 6.5% |
| Warm full handshake | 4.195 s | 4.000 s | 4.6% |
| Cold issuer signature | 2.300 s | 2.035 s | 11.5% |
| Cold CertificateVerify | 2.230 s | 1.985 s | 11.0% |
| Warm CertificateVerify | 1.215 s | 1.020 s | 16.0% |

Cold handshakes took 7.92–8.00 s before and 7.42–7.46 s after. Warm
times ranged from 4.17–4.23 s before and 3.95–4.02 s after. Even with
twice as many entries, preparing the two public tables on a cold
handshake fell from 2,035 to 1,940 ms. On a warm handshake the median
table lookup was below one 10 ms clock tick. The cached issuer check
rose from one tick to two. Each phase has its own median.
[Individual measurements](live-samples.csv) · [Medians and ranges](live-summary.csv)

## Handshake measurements

The two optimized sessions from the [X25519 agreement benchmark](../2026-12-09-dragonball-x25519-agreement)
provided the baseline. We re-extracted their Palm records and server logs,
verified the library and fixture hashes, then ran two fresh sessions with
the new 68K library. Each session alternated five cold and five warm full
handshakes. Each pooled median uses ten observations. Totals include
engine loading and exclude TCP setup.

Cold connections discarded the engine and trust context. Warm connections
reused the issuer check and the server's public point table. Every timed
connection verified a fresh signature and negotiated X25519 and
TLS_AES_128_GCM_SHA256 with a single ClientHello. All four sessions also
passed the hostname and CA rejection checks and a TLS 1.2 control.
Isolated rebuilds matched every PRC resource and the stripped TLS 1.3
executables. [Server records](live-connections.csv) ·
[Build and fixture hashes](live-metadata.json)

## Where verification time went

A repeated key skips table construction. On the fixed public signature
fixture, the point addition phase accounted for 69.6% of instructions
with a cached key. The verifier still splits the peer scalar into four
64-bit parts, but now uses signed four-bit windows. Each part selects
from its own base and its multiples by 3, 5 and 7. A carry out of bit
63 has its own digit. The generator still uses the six-tooth comb.

To build the additional points, the first doubling produces P and 2P
at the same Jacobian Z. An [equal-Z addition](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#addition-zadd-2007-m)
computes 3P and rescales 2P to the new Z. Repeating this step gives 5P
and 7P. The verifier continues doubling the rescaled 2P to obtain the
next shifted base. All 15 non-affine entries share a single inversion.
Both coordinates identify the cached public key. Only a valid signature
can replace the previous table.

The field kernels keep frequently used limbs and intermediate carries
in 68000 registers. Squaring starts each interior column with its first
off-diagonal term. Montgomery reduction keeps five 32-bit digits in
registers, changing their roles after each cancellation. Over 32 shared
fixtures the median field product fell from 1,384 to 1,284.5 instructions
and the median square from 1,243 to 1,015.5.
[Field instruction counts](field-instructions.csv)

## Linked verifier profile

| Metric | Baseline | Optimized |
| --- | ---: | ---: |
| First verification, instructions | 4,848,960 | 4,235,142 |
| Table preparation, instructions | 2,363,638 | 2,243,049 |
| Repeated key, instructions | 2,485,670 | 1,992,276 |
| Table lookup, instructions | 548 | 548 |
| Main loop doubling calls | 64 | 64 |
| Main loop addition calls | 111 | 94 |
| Peak stack on first verification | 1,948 B | 2,936 B |
| Peak stack on a repeated key | 1,948 B | 1,280 B |
| Cached public table | 512 B | 1,024 B |
| TLS 1.3 writable segment | 59,248 B | 59,760 B |
| Full 68K PRC | 640,351 B | 641,743 B |

Unicorn traced the linked 68000 verifier on one deterministic full-width
input. The caller had already calculated the two public scalars. The
warm run used a different valid signature to prime the table. The new
code used 12.7% fewer instructions on the first call and 19.8% fewer
on a repeated key. Stack depths are relative to verifier entry. The
larger temporary table and normalization workspace are reserved only
on a miss. The full PRC includes both TLS 1.2 and TLS 1.3 engines.
[Profile and hashes](profile-summary.csv) · [Counts by function](profile-symbols.csv)

## Verification and reproduction

Both linked 68K engines passed 7,178 field cases and 222 double-scalar
vectors, plus signature rejection, projective comparison and cache
replacement checks. Tests cover the exact unreduced 128-bit products,
all 16 table entries, signed digits across 16-bit boundaries and carries
out of each 64-bit part. The TLS 1.3 build also passed the private
P-256 fixed-base and agreement trace tests. The X25519 checks cover the
shared multiplication kernel, including its 192 public multiplier sources.

Save the two builds of `library/build/palm/68k/library-tls13.elf` as
`baseline.elf` and `candidate.elf`. In the optimized tree, with the
Unicorn environment active and the cross-toolchain on the path, run

```sh
make check
make -C library/bench key-exchange
bench=library/bench/baselines/2026-12-09-dragonball-p256-verify
nm=$(command -v m68k-none-elf-nm)
python3 library/tests/p256_field_68k_test.py candidate.elf "$nm" --baseline baseline.elf
for test in p256_verify p256_fixed p256_variable x25519_field
do
    python3 "library/tests/${test}_68k_test.py" candidate.elf "$nm"
done
python3 "$bench/profile-p256.py" baseline.elf candidate.elf "$nm" --output library/build/bench/verify
```

For the [handshake benchmark](../../README.md#dragonball-tls-13-handshakes),
use `--group x25519 --dragonball-overclock 1 --runs 2` for each build.
Reuse the server fixture, port and saved m515 session.
