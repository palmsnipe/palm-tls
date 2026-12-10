# 68K X25519 field squaring on the m515

The new field square brought median shared-secret computation from 1,690 ms to
1,550 ms and key generation from 520 ms to 480 ms on the stock-speed m515
emulator. Both the baseline and candidate standalone apps ran the same five
known-answer fixtures with the field objects from their respective production
builds. The direct comparison reuses the verified `27f1b7a` results database.

| Live TLS 1.3 median | Published v0.1.13 | `27f1b7a` | New square | Saved vs. `27f1b7a` | Saved vs. v0.1.13 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold full handshake | 7,465 ms | 6,895 ms | 6,730 ms | 2.39% | 9.85% |
| Warm full handshake | 3,995 ms | 3,780 ms | 3,615 ms | 4.37% | 9.51% |
| Key generation (cold and warm) | 540 ms | 520 ms | 480 ms | 7.69% | 11.11% |
| Cold shared secret | 1,760 ms | 1,690 ms | 1,555 ms | 7.99% | 11.65% |
| Warm shared secret | 1,760 ms | 1,690 ms | 1,550 ms | 8.28% | 11.93% |

## Handshake benchmark

CloudpilotEmu ran Palm OS 4.1 on the m515 at stock DragonBall speed.
Each build ran ten cold and ten warm full TLS 1.3 handshakes in two fresh
copies of the same saved session. The Palm clock ticks every 10 ms. Each
cold start reloads the engine and trust context. Each warm start reuses
the trust context and public verification table and negotiates fresh X25519
keys. Elapsed time includes engine loading and excludes the TCP connection
and post-handshake work.

Cold opens spanned 6.890–6.930 s on `27f1b7a` and 6.710–6.760 s on the candidate.
Warm opens spanned 3.770–3.820 s on `27f1b7a` and 3.590–3.640 s on the candidate.

The candidate ran against the same eight-anchor server fixture as the two
baselines. The reference timings were re-extracted from the original Palm
databases and checked against the library hashes and corresponding server
logs. All timed handshakes negotiated TLS_AES_128_GCM_SHA256 and X25519 with
one ClientHello. Each session passed hostname and CA rejection and the TLS
1.2 control. The published-release comparison also includes the preceding
P-256 and X25519 improvements.
[Raw handshake samples](samples.csv) · [Run medians and ranges](medians.csv) ·
[Release comparison](release-comparison.csv) · [Server checks](connections.csv) ·
[Build and fixture hashes](provenance.json)

## Arithmetic and footprint

Each of the three 128-bit partial squares in a field square now uses three
64-bit squares. At that width there are four diagonal terms and six distinct
cross terms. The 68000 kernel pairs its ten word multiplications so the
source word for one multiply is the complement of the other. This gives
each pair a fixed total number of set bits. The full 256-bit field square
uses 90 word multiplies before reduction, down from 108. On the same 32
inputs, the linked field square executed 1,208 instructions, down from
1,406. [Field instruction counts](field-instructions.csv)

| Linked TLS 1.3 metric | `27f1b7a` | New square |
| --- | ---: | ---: |
| Agreement, instructions | 4,354,724 | 4,103,660 |
| Agreement, word multiplies | 380,643 | 357,819 |
| Agreement, peak stack | 876 B | 876 B |
| Key generation, instructions | 1,361,293 | 1,298,329 |
| Key generation, word multiplies | 106,726 | 101,002 |
| Key generation, peak stack | 1,086 B | 1,086 B |
| Full 68K library | 642,471 B | 642,233 B |

Unicorn counted instructions and word multiplies on the same RFC 7748
fixture in both linked TLS 1.3 engines. Stack is measured from entry to
each X25519 operation. The candidate passed 4,669 linked field cases,
including exact unreduced squares with output guards. The two builds
matched the reference outputs on 198 blinded key generations and 240
agreements, including 30 expected rejections. Ordered instruction and data-address traces matched across
four private-input cases per operation within each build.
[Linked profiles](profile-summary.csv) · [Counts by function](profile-symbols.csv) ·
[Direct samples](direct-samples.csv) · [Direct timing ranges](direct-summary.csv) ·
[Direct benchmark provenance](direct-provenance.json)

## Reproduction

Save the full 68K `palm` build directories from `27f1b7a` and the candidate
as `base-palm` and `candidate-palm`. From the candidate checkout, run
the [native X25519 fixture](../2026-12-09-dragonball-x25519-products/direct-bench.py)
with the CloudpilotEmu executable and saved m515 session supplied through
`CLOUDPILOT` and `M515_SESSION`.

```sh
bench=library/bench/baselines
fixture=$bench/2026-12-09-dragonball-x25519-products/direct-bench.py
out=library/build/bench/reproduce-x25519-squares
for version in base candidate
do
    python3 "$fixture" build "$PWD/$version-palm" "$out/$version"
    python3 "$fixture" run --emulator "$CLOUDPILOT" --session "$M515_SESSION" \
        --dragonball-overclock 1 --prc "$out/$version/PalmTLSKeyExchangeBench.prc" \
        --output "$out/$version-run"
done
```

With the Unicorn Python environment active and the cross-toolchain on the
path, verify the linked arithmetic and collect the X25519 profiles.

```sh
make check
base=base-palm/68k/library-tls13.elf
candidate=candidate-palm/68k/library-tls13.elf
nm=$(command -v m68k-none-elf-nm)
python3 library/tests/x25519_field_68k_test.py "$candidate" "$nm" --baseline "$base"
python3 "$bench/2026-12-09-dragonball-x25519-agreement/profile-agreement.py" \
    "$base" "$candidate" "$nm" --output "$out/profile"
```

Use the same server fixture, port and benchmark app for the live tests,
with `--group x25519 --dragonball-overclock 1 --runs 2`.
[DragonBall handshake runner](../../README.md#dragonball-tls-13-handshakes)
