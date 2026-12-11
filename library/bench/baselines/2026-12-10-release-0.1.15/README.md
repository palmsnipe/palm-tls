# PalmTLS 0.1.14 to 0.1.15 on 68K and ARM

We compared the Full library PRCs downloaded from
[0.1.14](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.14)
with the [0.1.15 benchmark build](https://github.com/palmsnipe/palm-tls/actions/runs/48712909133)
at [7d3878d](https://github.com/palmsnipe/palm-tls/commit/7d3878d2bb5b409c8db38d7998d473514a89f286).
All times come from CloudpilotEmu and a local OpenSSL server. Each
percentage compares the medians for one device and condition.

## Palm m515 at stock speed

| Palm m515, full handshake | 0.1.14 | 0.1.15 | Time saved |
| --- | ---: | ---: | ---: |
| TLS 1.2, P-256, cold | 7,455 ms | 6,850 ms | 8.1% |
| TLS 1.2, P-256, repeat | 5,575 ms | 5,070 ms | 9.1% |
| TLS 1.3, X25519, cold | 6,750 ms | 6,175 ms | 8.5% |
| TLS 1.3, X25519, repeat | 3,640 ms | 3,190 ms | 12.4% |

Each build ran in two fresh copies of the same Palm OS 4.1 session.
The table pools six TLS 1.2 or ten TLS 1.3 observations per condition.
The 100 Hz Palm clock measured engine loading and the full handshake
with phase profiling enabled. TCP setup and subsequent application I/O
were outside the timed interval.

Cold opens followed a cache purge. Repeat opens reused the loaded
engine. TLS 1.2 rebuilt its trust context, while TLS 1.3 reused it.
The same server certificate and eight trust anchors were used throughout.
All 64 timed connections negotiated AES-128-GCM, performed a fresh key
exchange and exchanged encrypted application data. Each session also
rejected a wrong hostname and an untrusted issuer on TLS 1.3.

On repeat TLS 1.3 opens, median record processing during the handshake
fell from 320 to 70 ms. X25519 agreement fell from 1,560 to
1,460 ms and signature verification from 925 to 880 ms. Each phase has its own
median. The Full 68K PRC grew by 268 bytes to 647,157 bytes.

[Samples](samples.csv) · [Medians and ranges](medians.csv) ·
[Server checks](connections.csv) · [Build and fixture hashes](provenance.json)

## Tungsten E2 and Palm TX at 100 MIPS

| Certificate issuer | TLS 1.3 handshake | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | --- | ---: | ---: |
| P-256 | Cold full | 260 → 200 ms (23.1%) | 260 → 200 ms (23.1%) |
| P-256 | Repeat full | 160 → 100 ms (37.5%) | 160 → 100 ms (37.5%) |
| P-256 | Resumed | 130 → 70 ms (46.2%) | 130 → 70 ms (46.2%) |
| RSA-2048 | Cold full | 600 → 210 ms (65.0%) | 600 → 210 ms (65.0%) |
| RSA-2048 | Repeat full | 510 → 120 ms (76.5%) | 510 → 120 ms (76.5%) |
| RSA-2048 | Resumed | 130 → 70 ms (46.2%) | 130 → 70 ms (46.2%) |

The ARM measurements used TLS 1.3 with AES-256-GCM/SHA-384 and P-256
key exchange. Both server certificates have P-256 public keys. Changing
the issuer changes the work needed to verify the certificate. A resumed
connection skips that verification. Each cell shows 0.1.14 → 0.1.15
and the time saved across 15 opens per version. The Full ARM PRC shrank
by 1,956 bytes to 703,939 bytes.

[ARM samples, validation and reproduction](arm/README.md)

## Reproduction

For 68K, follow the [m515 runner instructions](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice with both Full 68K PRCs. Use fresh output directories and point
`REUSE_FIXTURE` at the first fixture directory on the second run.
Pool observations by version, protocol and cache state.

For ARM, follow the [two-board instructions](arm/README.md). The
benchmark ZIP on the GitHub release contains a separate comparison
using ChaCha20-Poly1305 and SHA-256 with profiling disabled.
