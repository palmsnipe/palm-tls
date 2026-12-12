# Signed P-256 key agreement on the stock m515

Median P-256 shared-secret computation fell from **1,970 to 1,770 ms**
against `10395f1` on an emulated Palm m515. That saved 200 ms per
agreement. TLS 1.2 with P-256 saved 190 ms on the first open and
200 ms on a repeat.

| Operation | Samples per build | Baseline median | Candidate median | Time saved |
| --- | ---: | ---: | ---: | ---: |
| P-256 shared secret | 5 | 1,970 ms | 1,770 ms | 10.2% |
| P-256 public key and encoding | 5 | 580 ms | 580 ms | 0.0% |
| TLS 1.2, P-256, cold | 6 | 6,520 ms | 6,330 ms | 2.91% |
| TLS 1.2, P-256, repeat | 6 | 3,945 ms | 3,745 ms | 5.07% |
| TLS 1.3, X25519, cold | 10 | 6,000 ms | 5,990 ms | 0.17% |
| TLS 1.3, X25519, repeat | 10 | 3,085 ms | 3,100 ms | -0.49% |

All times use the 100 Hz guest clock on Palm OS 4.1 in CloudpilotEmu
at 1× DragonBall speed. The [offline benchmark](../../key-exchange.c)
used a fresh session per build with five known answers per operation.
Baseline agreement took 1,970–1,980 ms and the candidate took
1,770–1,780 ms. Key generation spanned 580–590 ms in both runs.

[Offline samples](key-exchange.csv) · [App and object hashes](key-exchange-provenance.json)

## Full opens

The primary comparison pools two sessions per build, each with five
TLS 1.3 cold and repeat pairs and three TLS 1.2 pairs. We re-extracted
the two [baseline sessions](../2026-12-11-dragonball-p256-comb) from
the saved Palm databases and checked every row against the committed
measurements and original server logs. The Full 68K PRC matched the
baseline exactly, including its timestamps. Both candidate sessions
were fresh.

A cold open follows a purge. A repeat keeps the engine loaded and TLS
1.3 also keeps its trust context. The timer covers loading the engine
and completing the handshake. TCP setup and subsequent application I/O
fall outside the interval. The server uses a P-256 ECDSA certificate
and the client has eight trust anchors.

For TLS 1.2 the slowest candidate was faster than the fastest baseline
in both states. The usual TLS 1.3 server uses X25519, so it exercises
the shared ECDSA code but skips the optimized agreement path. Its
median agreement stayed at 1,460 ms. The full TLS 1.3 ranges overlap
in each state and the repeat median increased by 15 ms. These small
differences do not establish a consistent change in X25519 performance.

[Individual opens](samples.csv) · [Medians and ranges](summary.csv) ·
[Phase comparisons](comparison.csv) · [Server outcomes](connections.csv) ·
[Build and fixture hashes](provenance.json)

## TLS 1.3 with a P-256 retry

One additional session per build required P-256 on the TLS 1.3 server.
The client offered X25519 initially. The server logs confirm two
ClientHellos and a P-256 key share for each successful TLS 1.3 exchange
after HelloRetryRequest. Both builds used the same benchmark app,
library images, certificate and trust roots as the primary comparison.

| TLS 1.3 with P-256 | Samples per build | Baseline median | Candidate median | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Full open, cold | 5 | 7,170 ms | 6,990 ms | 2.51% |
| Full open, repeat | 5 | 4,280 ms | 4,080 ms | 4.67% |
| Agreement phase, cold | 5 | 2,010 ms | 1,810 ms | 9.95% |
| Agreement phase, repeat | 5 | 2,020 ms | 1,810 ms | 10.40% |

The agreement phase includes peer processing and conversion of the
result. The multiplication interval includes table construction. Its
median fell from 1,850 ms to 1,650 ms cold and from 1,850 ms to
1,650 ms on repeat. The individual phase medians need not sum to
the overall median. The retry sessions' TLS 1.2 measurements are listed
separately and excluded from the primary medians.

Across both comparisons, all 96 timed opens verified the certificate
chain and hostname, negotiated AES-128-GCM without resumption and
exchanged encrypted application data. All 12 wrong-hostname and
untrusted-issuer controls were rejected. These local emulator results
do not predict network latency or physical device timing.

[Retry samples and agreement phases](retry.csv) ·
[Retry session and server checks](retry-provenance.json)

## Why the agreement step is shorter

The [68K P-256 code](../../../src/tls_p256_68k.c) validates the affine
peer P before building a table. The previous four-bit schedule needed
multiples 1P through 15P and had to handle a zero digit at any position.
The new table holds the 16 odd multiples from 1P to 31P. One doubling
provides P and 2P at a common projective scale. Each addition produces
the next odd multiple and rescales 2P for the following addition.
Saving the scale factors lets the code walk backwards from the final
inverse using `1/Z[i-1] = h[i-1]/Z[i]`. The original peer is already
affine. The same addition formula builds the public ECDSA signer tables.

For an even scalar k, use the odd representative K = n − k, where n is
the group order. For odd k use K = k. The two possible points differ
only in the sign of Y, so they give the same shared X. The first point
is P at a fresh random scale. Each subsequent group of five bits b
contributes a signed digit `D = 2b − 31`. Five doublings and one addition
replace the current coefficient c with `32c + D`. Starting at 1 gives
`2 * floor(K / 2^bit) + 1` after the window starting at bit `bit`. The
last window starts at bit 1, so the final coefficient is K.

Each lookup scans all 16 rows and uses a mask for the sign. The private
addition formula requires distinct, non-opposite points. With A = 32c,
both A + D and A − D are positive since A ≥ 32 and |D| ≤ 31. Both are
below n until the last window. There A + D = K and A − D = K XOR 62.
The second value is below 2n and cannot be n. Bit 5 of n is zero, so
n XOR 62 would exceed n. This rules out both exceptional cases.

The private loop now performs **255 doublings and 51 additions**, down
from 256 and 64. Applying the random scale to the starting coordinates
once removes 126 field multiplications from the old per-window path.

## Linked profiles and package size

| TLS 1.2 fixture | Instructions before | Instructions after | Stack before | Stack after |
| --- | ---: | ---: | ---: | ---: |
| Agreement | 5,907,202 | 5,312,003 | 2,922 B | 2,590 B |
| Key generation | 1,761,046 | 1,762,082 | 1,020 B | 916 B |
| ECDSA, new signer | 4,010,283 | 4,011,549 | 3,186 B | 3,150 B |
| ECDSA, cached signer | 1,871,506 | 1,871,954 | 1,596 B | 1,596 B |

Agreement used 10.1% fewer instructions and 332 fewer stack bytes on
the linked fixture. The shared helpers increased key generation and
verification instruction counts by at most 0.06%. ECDSA still made
six heap requests with 5,320 peak live requested bytes in both engines.
These counts come from deterministic 68000 inputs. Public table setup
varies with the peer, so the trace tests with a different peer have
slightly different totals.

The Full 68K PRC grew from 649,935 to 649,999 bytes. Modern also grew by
64 bytes and TLS 1.3 Only by 32 bytes. The TLS 1.1 ELF, ARM image, four
ARM packages' resources and generated comb tables remained identical.

[Key exchange profile](stack.csv) · [Verification profile](verify.csv) ·
[Build and measurement hashes](package-checks.json)

## Checks and reproduction

Both linked engines passed 128 agreement cases and six rejections each.
The [agreement tests](../../../tests/p256_variable_68k_test.py) exercise
all 32 digit encodings at all 51 positions for both scalar parities,
including windows that cross limb boundaries. Four cases check the
initial blinding value, the intermediate projective points and the final
shared secret. With the peer held fixed, the four instruction and
data-address traces matched within each engine (5,314,690 instructions
and 2,332,537 data accesses). This checks the sampled executions and
does not establish physical device timing behavior.

The [field tests](../../../tests/p256_field_68k_test.py) reconstruct
each peer table with independent affine additions, exercise a zero
final scale and compare selection traces for every row of both tables.
Each engine also passed 552 fixed-base cases, 815 verification scalar
pairs, nine scalar rejections, two injected allocation failures, 230
double-scalar vectors and 120 end-to-end ECDSA cases.

Build each revision with `make check`. Save the Full PRC and linked
ELFs separately. Use the [linked test and profile commands](../2026-12-11-dragonball-p256-comb/README.md#verification-and-reproduction)
with the updated tests. Run the [key exchange benchmark](../../README.md#dragonball-x25519-and-p-256-key-exchange)
at 1× for each revision. Use the [dual-protocol runner](../2026-12-09-dragonball-private-p256/README.md#reproduction)
with a new private output directory each time. The second and third
comparisons reuse the fixture generated in the first.

```sh
runner=library/bench/baselines/2026-12-09-dragonball-private-p256/reproduce.sh
OUTPUT_DIR="$OUT/first" TLS13_GROUP=x25519 bash "$runner"
export REUSE_FIXTURE="$OUT/first/fixture"
OUTPUT_DIR="$OUT/second" TLS13_GROUP=x25519 bash "$runner"
OUTPUT_DIR="$OUT/retry" TLS13_GROUP=p256 bash "$runner"
```

Set `OUT` to an existing directory and export the runner inputs as
described in its instructions. Pool individual opens by build, protocol
and cold or repeat state for the first two runs. Keep the retry run
separate.
