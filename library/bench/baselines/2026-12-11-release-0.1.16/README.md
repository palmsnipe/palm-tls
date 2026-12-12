# PalmTLS 0.1.15 to 0.1.16 on 68K and ARM

We compared the Full libraries from [0.1.15](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.15)
with the [0.1.16 benchmark build](https://github.com/palmsnipe/palm-tls/actions/runs/48931517465)
at [b44b45a](https://github.com/palmsnipe/palm-tls/commit/b44b45a526a8b6f8da91e4748bfe13b39ba8f9b5). These are guest times on local
CloudpilotEmu sessions. Physical handhelds and remote servers may differ.

## Handshake times on 68K

| Palm m515, full open | 0.1.15 | 0.1.16 | Time saved |
| --- | ---: | ---: | ---: |
| TLS 1.2, P-256, cold | 6,850 ms | 6,340 ms | 7.4% |
| TLS 1.2, P-256, repeat | 5,065 ms | 3,740 ms | 26.2% |
| TLS 1.3, X25519, cold | 6,190 ms | 6,010 ms | 2.9% |
| TLS 1.3, X25519, repeat | 3,195 ms | 3,095 ms | 3.1% |

The Palm m515 emulator ran at stock DragonBall speed. Each median
covers six TLS 1.2 or ten TLS 1.3 full opens per version and condition.
Both protocols used AES-128-GCM.

## Handshake times on ARM

Each cell shows median milliseconds for 0.1.15 → 0.1.16 and the
percentage of time saved. Each median covers 15 opens per version on
the named emulator at 100 MIPS.

| Issuer | TLS 1.3 open | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | --- | ---: | ---: |
| P-256 | Cold full | 200 → 140 (30.0%) | 200 → 140 (30.0%) |
| P-256 | Repeat full | 100 → 70 (30.0%) | 100 → 60 (40.0%) |
| P-256 | Resumed | 70 → 40 (42.9%) | 70 → 40 (42.9%) |
| RSA-2048 | Cold full | 210 → 140 (33.3%) | 210 → 140 (33.3%) |
| RSA-2048 | Repeat full | 120 → 70 (41.7%) | 120 → 60 (50.0%) |
| RSA-2048 | Resumed | 70 → 40 (42.9%) | 70 → 40 (42.9%) |

Both ARM server certificates used P-256 public keys. One issuer used
ECDSA with P-256 and the other used RSA-2048. Both tests used P-256
key exchange and AES-256-GCM/SHA-384. Resumed sessions used tickets.

All tests used CloudpilotEmu, a local server and eight trust anchors.
A cold open includes engine loading. A repeat keeps the engine loaded
and performs a full handshake. The Palm clock ticks every 10 ms.
Timings exclude TCP setup and application data transfer.

## Method and validation

Each m515 build ran in two fresh copies of the same Palm OS 4.1 session.
The client recorded engine load and handshake phases. Cold opens followed
a purge. Repeat opens used the resident engine. TLS 1.2 builds a fresh
trust context on each open and TLS 1.3 can reuse its trust context.
All 64 timed opens verified the peer, performed fresh key exchange and
exchanged encrypted application data. The four sessions also rejected
eight TLS 1.3 attempts with a wrong hostname or untrusted issuer.

The ARM comparison used an external Palm clock with phase profiling
disabled. It covers 360 opens across two devices and two issuer types.
The same server fixture and benchmark app were used for both versions
of each test, with the native image taken from the measured library.
The benchmark ZIP on GitHub includes a separate comparison with
ChaCha20-Poly1305 and SHA-256 against the final release candidate.

| Full library | 0.1.15 → 0.1.16 (change in bytes) |
| --- | ---: |
| 68K | 647,157 → 649,963 bytes (+2,806) |
| ARM | 703,939 → 712,129 bytes (+8,190) |

[m515 samples](samples.csv) · [Medians and ranges](medians.csv) ·
[Server checks](connections.csv) · [Build and fixture hashes](provenance.json) ·
[ARM samples and validation](arm/README.md)

## Reproduction

Follow the [stock m515 instructions](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice with the Full libraries and the default X25519 setting. Use new
output directories and point `REUSE_FIXTURE` at the first fixture on
the second run. Pool individual observations by build, protocol and
cold or repeat state. For ARM use the [two-board runner](arm/README.md#reproduction).
