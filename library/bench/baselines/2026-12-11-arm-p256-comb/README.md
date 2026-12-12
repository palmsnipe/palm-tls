# ARM P-256 generator multiplication

The signed comb reduced median time for a P-256 key generation call
by **18.02% on the Tungsten E2** and **18.46% on the Palm TX** against
`9354b96`. These are cp-uarm results at 100 MIPS. They include the
68K to ARM transition, reduction of a supplied 40-byte sample, generator
multiplication and affine output. The timer excludes the RNG and
wolfSSL's import of the key pair.

| Model | Operation | Baseline ms | Signed comb ms | Time saved |
| --- | --- | ---: | ---: | ---: |
| E2 / PXA255 | Generate key pair | 4.336 | 3.555 | 18.02% |
| TX / PXA270 | Generate key pair | 5.078 | 4.141 | 18.46% |
| E2 / PXA255 | Multiply generator and map | 4.258 | 3.398 | 20.18% |
| TX / PXA270 | Multiply generator and map | 5.000 | 4.063 | 18.75% |

The [Palm benchmark](paired.py) loads both native images into one app.
Each launch warms both images and times five pairs of 128 calls per
operation, alternating the first slot. The second launch reverses the
resource slots. All 40 pairs improved. Every call checks its return code.
After each batch the app compares the complete buffer with an independent
Python result, including unchanged input and output padding. No other
cp-uarm process was detected at any of the four launches.
[Raw ticks](paired-samples.csv) · [Medians](paired-summary.csv) · [Image checks](paired-checks.json)

## Native cost and size

| Layout | ARM image bytes | Key generation | Affine generator | Raw generator |
| --- | ---: | ---: | ---: | ---: |
| Original, 3 × 31 rows | 54,060 | 380,069 | 371,119 | 308,228 |
| Signed, 4 × 16 rows | 51,564 | 324,310 | 315,360 | 252,469 |
| Signed, 4 × 32 rows | 55,660 | 307,778 | 298,828 | 235,937 |

The last three columns count ARM instructions with Unicorn. The two
XScale models and all four request alignments agreed. The compact
five-tooth experiment saves 4,096 bytes relative to the selected layout
but needs 16,532 extra instructions per key pair. Only the six-tooth
candidate went through the Palm timings and TLS suite.
[Command 21](keygen.csv) · [Point operations](instructions.csv) · [Compact experiment](compact-instructions.csv)

The selected tables grew from 5,952 to 8,192 bytes. Removing the handling
of zero digits and other code changes saved 640 bytes. Only `armc:1`
changed in the four ARM packages, adding 1,600 bytes each. The four ARM
engine ELFs, 68K comb include and all resources of the three 68K packages
were identical. [Package checks and hashes](package-checks.json)

The deepest observed stack access fell from 888 to 784 bytes for key
generation and from 872 to 768 bytes for command 1 with the generator.
General-point multiplication used 61 fewer instructions with unchanged
stack depth. The field, mapping, validation, double-scalar and signature
controls retained their counts and stack depths.
[Stack measurements](stack.csv) · [Baseline traces](baseline-keygen-traces.csv) · [Candidate traces](keygen-traces.csv)

## Signed digits and exceptional points

For the reduced scalar `k`, choose odd `K = k` for odd inputs and
`K = n − k` otherwise. Negate the final point for even inputs. Command 21
still exports the original `k`. Assign a positive sign to bit 263 and
use bit `i+1` of zero-extended `K` as the positive sign flag for each
lower power of two. The sum is `2^263 − (2^263 − 1) + 2 floor(K/2) = K`.

In window `w`, table `j` supplies positions `w + 11(4i + j)` for
`i = 0…5`. The [generator](../../../tools/generate-p256-comb.mjs)
stores only points with a positive highest sign. The [ARMlet](../../../arm/multiply.c)
complements the five lower signs when needed, scans all 32 rows for
both coordinates, and conditionally negates Y. Every digit is nonzero.
Starting with the highest digit and descending in both indices reduces
the work from 17 to 10 doublings and from 53 to 43 mixed additions.

For the accumulator coefficient `A` and incoming digit `D`, both
`A+D` and `A−D` retain the positive leading term. In window 10 they
are below `2^254`. At windows 1 through 9, already processed signs at
positions 263 down to `254+w` contribute exactly `2^254` after scaling
by `2^(−w)`. Lower positions contribute less in magnitude. Thus neither
sum can reach the order `n`. In window zero both sums are below
`2^256 < 2n` and even until the final table. At that table `A+D = K`.
If `A−D = n`, flipping the last digit would give `K` by toggling bits
`1+44i` of `n`. Bit 221, the highest of these, is zero in `n`, so
this would contradict `K ≤ n`. Only a zero residue reaches infinity, at the final
addition. The call then returns an error with the output untouched.

## TLS 1.3 opens

The [release benchmark](../../release.c) times from the end of TCP
connect to TLS readiness, including cold engine load and trust setup.
Each cell below is the mean of 60 opens per build. Each board ran
three sessions per certificate chain, with five cold, warm and resumed
triples per session.

| Operation | E2 mean ms | TX mean ms | Median on both boards, both builds |
| --- | ---: | ---: | ---: |
| Cold full | 150.17 → 147.83 | 153.83 → 152.17 | 150 ms |
| Warm full | 69.50 → 69.17 | 68.50 → 68.50 | 70 ms |
| Resumed | 44.67 → 43.50 | 43.33 → 44.33 | 40 ms |

Across both boards the mean dropped from 88.33 to 87.58 ms. Cold opens
accounted for 240 of the 270 ms saved over 360 opens. The Palm timer
advances in 10 ms increments. Other emulators overlapped three of
24 baseline sessions and two of 24 candidate sessions. Individual
chain results varied in both directions, including a 4 ms increase in
mean resumed time on TX with an RSA-2048 issuer and P-256 server.
The isolated batches provide stronger evidence of the speedup.

We rechecked the [prior study](../2026-12-11-arm-rsa-conversion)'s 360
baseline opens against the guest backups and server logs, then ran 360
candidate opens. Each used eight trust anchors, P-256 ECDHE and
`TLS_AES_256_GCM_SHA384`. Two chains paired P-256 servers with RSA-2048
or RSA-4096 issuers. The other chains used either two P-256 keys or
two RSA-2048 keys. The logs confirmed 360 ECDSA and 120 RSA-PSS full
handshakes plus 240 resumptions, with one ClientHello per connection.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Method and hashes](handshake-metadata.json)

## Verification and reproduction

The [crypto tests](../../../tests/crypto_oracle_test.py) passed on the
host, TI925T, PXA255 and PXA270. Per backend they covered 148 scalar
products and 67 key generation requests. Eleven constructed odd scalars
cover all 256 combinations of table, row and sign. Tests also exercise
even complements, invalid headers, zero residues, near cancellation,
above-order inputs and request alignment. The [key generation probe](count-keygen.py)
reconstructed every stored point from its signed integer coefficient
and matched the complete aligned table in each signed image.

Eight valid draws produced identical control and address traces within
each tested ARM build and CPU. This check cannot establish physical
multiplier or cache timing. The host ARMlet math tests also passed
with AddressSanitizer and UndefinedBehaviorSanitizer. A separate host
cross-check compared 4,674 key pairs against Python scalar reduction
and Node's `prime256v1` public points.

The [Browser package](smoke-checks.json) passed ten full RSA-PSS opens
and five resumptions per board. The [AES-128-GCM profile](mixed-profile.csv)
covered 120 opens across both builds. Both boards passed all six
[regressions](mixed-checks.json), including trust ownership, hostname
and CA handling, purge, cancellation, slot isolation, and full and
resumed TLS 1.2.

Build `9354b96` with `make check` and `make -C library profiles`. Save
`library/build/palm/PalmTLSArm.prc` and `library/build/palm/armc0001.bin`
as `baseline.prc` and `baseline.bin`. Repeat for the candidate and run
`make -C library test-arm`. From the candidate repository root, use
the project's Unicorn environment for these probes.

```sh
base=library/bench/baselines
study="$base/2026-12-11-arm-p256-comb"
image=library/build/palm/armc0001.bin
probe="$base/2026-12-08-arm-p256/count-p256.py"
python3 -B "$probe" baseline.bin "$image"
python3 -B "$probe" baseline.bin "$image" --stack
python3 -B "$study/count-keygen.py" baseline.bin "$image"
for file in baseline.bin "$image"; do
  python3 -B "$base/2026-12-11-arm-p256-keygen/trace-keygen.py" "$file"
done
```

To reproduce the optional compact column, build an isolated copy of the
ARMlet with generator width 5, matching layout assertions (4 tables, width
5, 13 windows, 16 rows), and the positive top bit test changed from 264
to 260. Pass that image with `--compact` to `count-keygen.py` and as the
second image to `count-p256.py`.

For the paired timing test, export `CP_UARM`, `E2_SESSION` and
`TX_SESSION` with the executable and initialized session paths. Store
guest backups and generated keys privately.

```sh
work=$(mktemp -d)
python3 -B "$study/paired.py" "$work/paired" baseline.prc \
  library/build/palm/PalmTLSArm.prc
```

For the [four TLS fixtures](../2026-12-10-arm-import/README.md#reproduction),
change `('mixed4096', 1, '0403')` to `('mixed4096', 3, '0403')` in the
generated runner before launching it. For the Browser test, use the RSA
server fixture and [bind the client](../../bind-release-image.py) to
`PalmTLSArm-Browser.prc`. Use the [handshake profiler](../../README.md#full-and-resumed-tls-13-handshakes)
for the AES-128 regression runs.
