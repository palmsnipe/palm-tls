# PalmTLS 0.1.13 to 0.1.14 on the Palm m515

We compared the Full 68K library from the [0.1.13 release](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.13)
with the [0.1.14 benchmark build](https://github.com/palmsnipe/palm-tls/actions/runs/48483150817)
at [`7d3bab2`](https://github.com/palmsnipe/palm-tls/commit/7d3bab27765eb736236fdb3def94a47b0a6abf5d).
CloudpilotEmu ran Palm OS 4.1 at stock DragonBall speed against a local
OpenSSL server. Both builds used the same benchmark application, starting
session, server certificate and eight trust anchors.

| Full handshake on a Palm m515 | 0.1.13 | 0.1.14 | Time saved |
| --- | ---: | ---: | ---: |
| TLS 1.2, P-256, cold | 14,025 ms | 7,440 ms | 47.0% |
| TLS 1.2, P-256, repeat | 13,865 ms | 5,580 ms | 59.8% |
| TLS 1.3, X25519, cold | 7,455 ms | 6,745 ms | 9.5% |
| TLS 1.3, X25519, repeat | 4,000 ms | 3,635 ms | 9.1% |

Each figure is the median of six TLS 1.2 or ten TLS 1.3 handshakes per
version and condition. We pooled individual samples from two sessions per
version. The first 0.1.13 session came from the [signer table comparison](../2026-12-10-dragonball-signer-tables).
We checked all four Palm results databases against the server logs.

Cold opens followed a cache purge. Repeat opens reused the loaded engine.
TLS 1.2 rebuilt its trust context and TLS 1.3 reused it. Each connection
performed a fresh key exchange. All 64 successful connections negotiated
AES-128-GCM and exchanged encrypted application data. Each session also
rejected a wrong hostname and an untrusted issuer on TLS 1.3.

The 100 Hz Palm clock measured engine loading and the handshake with phase
profiling enabled. TCP setup and application I/O fell outside the timed
interval. Each percentage compares the two medians for that row.

The Full 68K library grew from 641,707 to 646,889 bytes. Keeping the second
P-256 signer table uses an extra 1,026 bytes per loaded TLS 1.2 or 1.3 engine.

[Samples in ticks](samples.csv) · [Medians and ranges](medians.csv) ·
[Server checks](connections.csv) · [Build, fixture and result hashes](provenance.json)

## Reproduction

Follow the [m515 benchmark instructions](../2026-12-09-dragonball-private-p256/README.md#reproduction)
with the two Full 68K release PRCs. Run the script twice with distinct
output directories, setting `REUSE_FIXTURE` to the first fixture directory
for the second run. Pool the samples by version, protocol and cache state.
The provenance file records the measured PRC hashes and a second hash
for the 0.1.14 library with its Palm database creation and modification
timestamps (bytes 36–43) zeroed for comparison across builds.
