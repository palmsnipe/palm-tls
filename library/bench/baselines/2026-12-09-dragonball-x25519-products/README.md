# 68K X25519 field products on the m515

Faster X25519 arithmetic saved 105 ms on the median cold TLS 1.3
handshake and 95 ms on the warm handshake against `04297b8` on the
stock-speed m515 emulator. The comparison with published v0.1.13
also includes the two preceding P-256 verification optimizations.

| Live TLS 1.3 median | v0.1.13 | `04297b8` | X25519 candidate | Time saved vs. `04297b8` | Time saved vs. v0.1.13 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold full handshake | 7,465 ms | 7,000 ms | 6,895 ms | 1.5% | 7.6% |
| Warm full handshake | 3,995 ms | 3,875 ms | 3,780 ms | 2.5% | 5.4% |
| Key generation (cold and warm) | 540 ms | 540 ms | 520 ms | 3.7% | 3.7% |
| Shared secret (cold and warm) | 1,760 ms | 1,760 ms | 1,690 ms | 4.0% | 4.0% |

Cold totals ranged from 6.980–7.040 s on `04297b8` to 6.890–6.930 s on the candidate.
Warm totals ranged from 3.850–3.890 s on `04297b8` to 3.770–3.820 s on the candidate.

The direct known-answer benchmark measured key generation at 520 ms, down
from 540 ms (3.7%). Shared-secret computation took 1,690 ms, down
from 1,760 ms (4.0%).

## Measurement

The direct benchmark links the production X25519 objects into a Palm app.
It times the native fixed-base key generator and the shared-secret operation
against five fixed inputs per build, then checks every byte of each result.
One fixture comes from RFC 7748. Four deterministic fixtures use Node's
X25519 implementation for their expected outputs. Both apps use the same
driver, fixture table, emulator and saved Palm OS 4.1 m515 session.
They also check a noncanonical peer and rejection of a low-order peer.
[Direct samples](direct-samples.csv) · [Direct ranges](direct-summary.csv) ·
[Build and fixture hashes](direct-provenance.json)

Live TLS ran on CloudpilotEmu at stock DragonBall speed against a local
server. Each build used two fresh copies of the same saved session.
Each session alternated five cold and five warm full TLS 1.3 handshakes.
Cold opens include loading the engine and trust context. Warm opens reuse
the trust context and the server's public point table, but still generate
fresh X25519 shares and verify a fresh P-256 signature. The totals exclude
TCP connect and post-handshake processing. The Palm clock runs at 100 Hz.
The candidate runs were collected for this comparison. The two references
were re-extracted from the original Palm databases, with matching fixture,
server logs and library hashes. All timed connections negotiated X25519
and TLS_AES_128_GCM_SHA256 in one ClientHello. Hostname rejection, untrusted
CA rejection and the TLS 1.2 control passed in each session.
[Handshake samples](samples.csv) · [Ranges](medians.csv) ·
[Three-build comparison](release-comparison.csv) · [Server checks](connections.csv) ·
[Live fixture and hashes](provenance.json)

## Arithmetic and footprint

The private field multiplier now splits each 128-bit partial product
into three 64-bit products using Karatsuba. This cuts the 16-bit
multiplications per 256-bit private product from 192 to 144, before
modular reduction. Each pair of multiplications uses a source word
and its bitwise complement. The pair has the same total number of set
bits for every input. Sign corrections use a fixed sequence of
instructions. Carry and borrow corrections now propagate through eight
32-bit limb pairs, reducing the work in field addition, subtraction and
reduction.

| Linked TLS 1.3 metric | `04297b8` | Candidate |
| --- | ---: | ---: |
| Key generation, word multiplies | 126,694 | 106,726 |
| Agreement, word multiplies | 429,891 | 380,643 |
| Key generation, instructions | 1,349,753 | 1,361,293 |
| Agreement, instructions | 4,348,000 | 4,354,724 |
| Peak stack during key generation | 1,046 B | 1,086 B |
| Peak stack during agreement | 836 B | 876 B |
| Full 68K library | 642,481 B | 642,471 B |

The new implementation executes more instructions overall and fewer
word multiplies. Stack high-water marks are relative to each function's
entry point. Only the TLS 1.3 engine resources changed in the full
68K library. [Linked profile](profile-summary.csv) · [Counts by function](profile-symbols.csv)

## Verification and reproduction

The candidate passed 4,497 linked field tests, including 192 exact
unreduced half-products. On zero, all-one and random inputs, tracing the
executed instructions found 72 complementary source pairs per private
multiply and 54 per square. Both builds passed 198 blinded key generation
cases and 240 agreement cases including 30 expected rejections. Within
each build, four different private-input cases per operation had identical
instruction and data-address traces. These are checks of the linked
68000 code. Elapsed times come from the emulated m515's Palm clock.

Save the full 68K `palm` build directories from `04297b8` and the candidate
as `base-palm` and `candidate-palm`. Set `CLOUDPILOT` and `M515_SESSION`
to the emulator executable and reference session image. Run from the
candidate checkout.

```sh
bench=library/bench/baselines/2026-12-09-dragonball-x25519-products
out=library/build/bench/x25519-reproduction
for version in base candidate
do
    python3 "$bench/direct-bench.py" build "$PWD/$version-palm" "$out/$version"
    python3 "$bench/direct-bench.py" run --emulator "$CLOUDPILOT" --session "$M515_SESSION" \
        --dragonball-overclock 1 --prc "$out/$version/PalmTLSKeyExchangeBench.prc" \
        --output "$out/$version-run"
done
```

Use the Unicorn Python environment and the cross-toolchain on the path
for linked verification and profiling.

```sh
make check
base=base-palm/68k/library-tls13.elf
candidate=candidate-palm/68k/library-tls13.elf
nm=$(command -v m68k-none-elf-nm)
python3 library/tests/x25519_field_68k_test.py "$candidate" "$nm" --baseline "$base"
python3 library/bench/baselines/2026-12-09-dragonball-x25519-agreement/profile-agreement.py \
    "$base" "$candidate" "$nm" --output "$out/profile"
```

For live timing, use the same eight-anchor fixture, port and benchmark app
for each build with `--group x25519 --dragonball-overclock 1 --runs 2`.
[DragonBall handshake runner](../../README.md#dragonball-tls-13-handshakes)
