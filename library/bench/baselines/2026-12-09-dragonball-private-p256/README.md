# Private P-256 key exchange on the stock m515

CloudpilotEmu ran the production 68K libraries at 1× DragonBall speed on a
Palm OS 4.1 m515 image. Compared with commit `f7f4755`, median TLS 1.2
handshake time fell by more than six seconds. Both libraries validated the
server certificate and hostname against the same eight-root fixture and
exchanged application data after each successful handshake.

| Full handshake | Samples per build | Baseline median | Candidate median | Time saved |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.2, P-256, cold | 3 | 13.570 s | 7.410 s | 45.4% |
| TLS 1.2, P-256, repeat | 3 | 13.400 s | 7.290 s | 45.6% |
| TLS 1.3, P-256 after retry, cold | 5 | 14.470 s | 8.370 s | 42.2% |
| TLS 1.3, P-256 after retry, repeat | 5 | 11.350 s | 5.230 s | 53.9% |
| TLS 1.3, X25519, cold | 5 | 6.730 s | 6.750 s | −0.3% |
| TLS 1.3, X25519, repeat | 5 | 3.620 s | 3.620 s | 0.0% |

The Palm clock ticks every 10 ms. Timings include engine load and handshake.
TCP setup and the encrypted request and reply fall outside the interval.
A cold measurement follows a cache purge. On repeat opens TLS 1.2 retains the
loaded engine and rebuilds the trust context. TLS 1.3 also reuses its trust
context and public verification table. Every timed connection performed a full
handshake with fresh ephemeral keys. Each build also rejected a wrong
hostname and an untrusted issuer on TLS 1.3. Candidate TLS 1.2 opens spanned
7.400–7.420 s cold and 7.260–7.300 s on repeat. [Individual handshake samples](samples.csv) ·
[Build, fixture and results hashes](provenance.json)

A second server configuration required P-256 for TLS 1.3. The production
client offered X25519 first and then sent a P-256 key share in response to
HelloRetryRequest. Warm P-256 agreement fell from 6.730 s to 2.270 s.
Server logs confirmed two ClientHellos, P-256, AES-128-GCM and a full
handshake for each sample. Both libraries used the same certificate,
app and original m515 image for this comparison. [P-256 retry samples](tls13-p256-retry.csv)

## Arithmetic and footprint

Private P-256 field multiplication and squaring now use the same exact
256-bit product kernels as X25519. Each pair of 68000 word multiplies has
complementary source operands. P-256 then reduces the product modulo its
own prime in eight 32-bit Montgomery rounds and always applies a masked
final subtraction.

| Private operation | Previous | Candidate |
| --- | ---: | ---: |
| Field multiplication, word multiplies | 512 | 144 |
| Field multiplication, linked instructions | 8,468 | 1,925 |
| Field squaring, word multiplies | 272 | 90 |
| Field squaring, linked instructions | 5,583 | 1,315 |
| P-256 key generation, peak stack | 978 B | 1,142 B |
| P-256 shared secret, peak stack | 2,868 B | 3,010 B |
| Full 68K PRC | 642,233 B | 644,613 B |

Stack depths are relative to the primitive's entry on one blinded linked
TLS 1.2 fixture. The maximum drop in the 68000 stack pointer matched the
deepest observed stack access. Sharing the product calls also added 20 B
to peak X25519 key-generation stack and 84 B to agreement on the linked
TLS 1.3 fixture. Its word-multiply counts stayed the same.
[P-256 measurements](p256-stack.csv) · [X25519 measurements](x25519-profile.csv)

The linked P-256 field oracles passed 9,300 TLS 1.2 cases and 10,397 TLS 1.3
cases. Across six private-input pairs each operation had the same ordered
instruction and data-address trace and complementary multiply sources.
On the TLS 1.2 engine, 355 fixed-base cases and 66 shared-secret cases
matched the reference, and six invalid inputs were rejected. On TLS 1.3,
4,669 linked X25519 field checks passed. Both builds matched the reference
on 198 blinded key generations and 240 agreements including 30 expected
rejections.

## Reproduction

From the repository root, set `M515_SESSION` to a ready m515 image,
`CLOUDPILOT` to the native DragonBall emulator, `BASELINE_PRC` and
`CANDIDATE_PRC` to the two production 68K libraries, and `OUTPUT_DIR` to a
new directory. Use a Python linked to OpenSSL with TLS 1.3 support for
`SERVER_PYTHON`. The [runner](reproduce.sh) applies the [timing patch](m515-tls12-timing.patch)
to a build-directory copy of the handshake app, then installs the same app
in fresh guest sessions for both libraries. It checks the Palm results
database and server logs before printing the medians.

```sh
bash library/bench/baselines/2026-12-09-dragonball-private-p256/reproduce.sh
```

The runner defaults to X25519 on TLS 1.3. Set `TLS13_GROUP=p256` to
require a P-256 retry in the same dual-protocol test. The server log
must show two ClientHellos for every successful TLS 1.3 connection
in this mode. TLS 1.2 uses P-256 in both modes.

To reproduce the TLS 1.3 retry measurements, run the standard
[handshake benchmark](../../README.md#dragonball-tls-13-handshakes)
from each revision with `--dragonball-overclock 1 --group x25519 --server-group p256
--port 23443 --runs 1` and the same fixture. The server log validator
expects two ClientHellos for that group combination.

With the repository's Unicorn test dependencies installed, run the
[field oracle](../../../tests/p256_field_68k_test.py) against each
production 68K ELF and the cross-toolchain's `m68k-none-elf-nm`.
Pass the corresponding baseline ELF after `--baseline` for instruction
counts. The [stack profiler](profile-stack.py) accepts `ELF NM --build LABEL`.
