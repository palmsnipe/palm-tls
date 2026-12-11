# Public P-256 verification on the Palm m515

The optimized 68K library saved a median **180 ms per cold open** on
both TLS 1.3 and TLS 1.2 compared with `87eb7be`. Repeat opens saved
55 ms and 80 ms respectively. CloudpilotEmu ran Palm OS 4.1 at stock
DragonBall speed. These results cover emulation only.

## Full handshakes

| Median time | Samples per build | `87eb7be` | Candidate | Time saved |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.3 cold open | 10 | 6,350 ms | 6,170 ms | 2.8% |
| TLS 1.3 repeat open | 10 | 3,230 ms | 3,175 ms | 1.7% |
| TLS 1.2 cold open | 6 | 7,015 ms | 6,835 ms | 2.6% |
| TLS 1.2 repeat open | 6 | 5,130 ms | 5,050 ms | 1.6% |
| TLS 1.3 signatures, cold | 10 | 3,585 ms | 3,400 ms | 5.2% |
| TLS 1.3 signatures, repeat | 10 | 920 ms | 870 ms | 5.4% |

On a cold TLS 1.3 open, checking the issuer signature saved 90 ms and
checking the live `CertificateVerify` signature saved 95 ms. On repeat,
the live signature fell from 910 to 860 ms. The two signer tables were
already cached. X25519 agreement stayed at 1,460 ms in both conditions.
The TLS 1.3 repeat ranges overlap at 3,210–3,240 ms before and
3,170–3,220 ms after. TLS 1.2 timing covers the whole open only.

The two baseline sessions came from the
[previous X25519 comparison](../2026-12-10-dragonball-x25519-ladder).
The archived Full 68K library matched `87eb7be` byte for byte. We extracted
the Palm databases again and checked all server logs. Two fresh sessions
ran the candidate with the same starting image, benchmark app, eight trust
anchors and local OpenSSL server.

Each cold open follows a purge. A repeat keeps the engine and public signer
tables loaded. TLS 1.3 also reuses its trust context. The timer includes
library loading and the handshake, excluding TCP setup and subsequent
application I/O. Each phase has its own median. The 100 Hz Palm clock
has 10 ms resolution.

All 64 timed connections completed full handshakes with fresh keys,
verified the certificate chain and hostname, and exchanged encrypted
application data. TLS 1.3 used X25519 and TLS 1.2 used P-256 for key
exchange. Both used ECDSA signatures and AES-128-GCM. Each of the four
sessions also rejected a wrong hostname and an untrusted issuer on TLS 1.3.

[Individual timings](samples.csv) · [Medians and ranges](summary.csv) ·
[Phase comparisons](comparison.csv) · [Server checks](connections.csv) ·
[Handshake hashes](provenance.json)

## Isolating the arithmetic changes

The standalone app measured 256 consecutive operations per sample with
five starting points per build. Each column used the same benchmark
object and a fresh copy of the same m515 session. The timer covers just
the loop. Before recording a sample, the app checked all 96 bytes of
the final Jacobian point against an independent affine calculation and
a separately tracked projective scale.

| Median batch | `87eb7be` | Reuse squares only | New multiplier only | Both | Time saved with both |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 public doublings | 980 ms | 950 ms | 950 ms | 930 ms | 5.1% |
| 256 mixed additions | 1,460 ms | 1,430 ms | 1,410 ms | 1,380 ms | 5.5% |

* A public doubling already has Y² and Z². A mixed addition already has
  Z² and h², where h is the difference between the scaled X coordinates.
  Computing `((u + v)² − u² − v²) / 2` in the field gives the same YZ or
  Zh as before. For each ordinary update, the square takes 90 word
  multiplications instead of the product’s 144. The remaining work is
  field addition, subtraction and halving.
  Equal and opposite inputs still take their existing paths.
* Each 64-bit public product now collects the odd columns in registers,
  shifts by 16 bits once and adds the even columns using 32-bit carry
  chains. The 256-bit multiplier uses nine of those products. Across 32
  matching inputs its median fell from 1,417.5 to 1,219.5 instructions.

The new arithmetic runs on public inputs. The private scalar paths keep
their existing field operations. Public P-256 peer-table preparation for
key agreement also uses the updated point routines.

[Point samples](point-samples.csv) · [Build and result hashes](point-provenance.json) ·
[Field profiles](field-instructions.csv)

## Linked verification and memory

Unicorn traced one full-width P-256 verification on the TLS 1.3 engine.
The measurement starts after wolfSSL computes the two public scalars.
The cache-hit case uses a different signature for a previously verified
signer. Counts include public-key validation and the final comparison.

| Per signature | First use before | First use after | Cache hit before | Cache hit after |
| --- | ---: | ---: | ---: | ---: |
| Instructions | 4,248,877 | 3,857,475 | 2,029,225 | 1,825,329 |
| Word multiplies | 398,466 | 379,566 | 193,140 | 184,662 |
| Data accesses | 2,019,163 | 2,032,498 | 933,390 | 936,146 |
| Peak verifier stack | 2,990 B | 2,978 B | 1,332 B | 1,344 B |

Instructions fell by 9.2% on first use and 10.0% on a cache hit.
Data accesses rose by 0.7% and 0.3% respectively. The two signer tables
occupy the same space. The Full 68K PRC grew from 647,161 to 647,193 bytes.
Modern grew by 32 bytes and TLS 1.3 Only by 16. The TLS 1.1 ELF and the
resource payloads of all four ARM libraries were byte-identical.

[Verifier profile](profile-summary.csv) · [Counts by function](profile-symbols.csv) ·
[Alternating TLS 1.2 signers](signers.csv)

## Checks and reproduction

`make check` passed. The linked 68K tests passed 9,636 field and point
cases for TLS 1.2 and 10,736 for TLS 1.3, including 218 public point checks
per engine. These cover the exact X, Y and Z coordinates, in-place and
separate outputs, doubling and cancellation. Both engines passed 222
double-scalar vectors, 18 cache checks, 355 generator cases, 66 agreements
and six expected rejections.

Build both revisions with `make check` and save each `library/build/palm`
directory as `base-palm` or `candidate-palm`. Use a ready m515 session
and a DragonBall build of CloudpilotEmu. From the repository root, run
the [standalone driver](point-chain.py) with its [timing loop](point-chain.c).

```sh
fixture=library/bench/baselines/2026-12-10-dragonball-p256-verification/point-chain.py
out=library/build/bench/point-reproduction
for version in base candidate
do
    python3 "$fixture" build "$PWD/$version-palm" "$out/$version"
    python3 "$fixture" run --emulator "$CLOUDPILOT" --session "$M515_SESSION" \
        --dragonball-overclock 1 --prc "$out/$version/PalmTLSKeyExchangeBench.prc" \
        --output "$out/$version-run"
done
```

For the isolated variants, apply just the `MultiplyPublic64` block or just
the `SetZPublic` and point-operation changes to `87eb7be`. To reproduce the
[linked verifier profile](../2026-12-09-dragonball-p256-verify/profile-p256.py),
pass the baseline and candidate `68k/library-tls13.elf`, the toolchain's
`m68k-none-elf-nm` and `--output DIR` in the Unicorn test environment.
Use the [signer profiler](../2026-12-10-dragonball-signer-tables/profile-signers.py)
with both `68k/library.elf` files and the same `nm` for TLS 1.2.

Run the [dual-protocol handshake benchmark](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice in separate directories. Set `REUSE_FIXTURE` to the first fixture
directory on the second run. Pool individual samples by build, protocol
and cache state before taking medians.
