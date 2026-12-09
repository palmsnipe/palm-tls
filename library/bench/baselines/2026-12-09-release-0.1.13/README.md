# PalmTLS 0.1.12 to 0.1.13

We compared the Full library PRCs from the [0.1.12 release](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.12)
with the [0.1.13 benchmark build](https://github.com/palmsnipe/palm-tls/actions/runs/48238913704)
at [`c48c305`](https://github.com/palmsnipe/palm-tls/commit/c48c3059264d31735f834252718c727104e7dc82). The fixture, benchmark code,
emulator and starting session were held constant within each comparison.
These are CloudpilotEmu timings against a loopback OpenSSL server. The Palm
clock resolves 10 ms. Physical handhelds and Internet paths may differ.

## DragonBall full TLS 1.3 handshakes

| Palm m515 at stock speed | 0.1.12 | 0.1.13 | Less time |
| --- | ---: | ---: | ---: |
| Cold full handshake | 12,230 ms | 7,460 ms | 39.0% |
| Warm full handshake | 8,460 ms | 3,990 ms | 52.8% |
| P-256 CertificateVerify, cold | 3,285 ms | 1,990 ms | 39.4% |
| P-256 CertificateVerify, warm | 3,310 ms | 1,010 ms | 69.5% |
| X25519 key generation, warm | 1,230 ms | 540 ms | 56.1% |
| X25519 shared secret, warm | 3,240 ms | 1,760 ms | 45.7% |

The Palm OS 4.1 m515 ran at stock speed with phase profiling enabled.
Two sessions per build each alternated five cold and five warm handshakes.
Cold starts discarded the engine and trust context. Warm starts reused
them and still performed X25519 and verified a fresh P-256 signature.
All 40 probes negotiated TLS_AES_128_GCM_SHA256 with one ClientHello.
Each session also checked hostname and CA rejection and a TLS 1.2 control.

Total elapsed time includes engine loading and excludes TCP setup.
Each row is a separate median of ten samples. The rows for individual
phases overlap the full-handshake totals. Time saved is one minus the
ratio of the new median to the old one.

[Samples in ticks](samples.csv) · [Medians and ranges](medians.csv) ·
[Server checks](connections.csv) · [Build and fixture hashes](provenance.json) ·
[Handshake procedure](../../README.md#dragonball-tls-13-handshakes)

## XScale TLS 1.3 application transfers

| Cipher and device | Upload (KiB/s) | Download (KiB/s) |
| --- | ---: | ---: |
| AES-128-GCM on Tungsten E2 (PXA255) | 556.5 → 948.1 (+70.4%) | 533.3 → 853.3 (+60.0%) |
| AES-128-GCM on Palm TX (PXA270) | 568.9 → 948.1 (+66.7%) | 533.3 → 825.8 (+54.8%) |
| ChaCha20-Poly1305 on Tungsten E2 (PXA255) | 1,828.6 → 2,133.3 (+16.7%) | 1,505.9 → 1,706.7 (+13.3%) |
| ChaCha20-Poly1305 on Palm TX (PXA270) | 1,828.6 → 2,133.3 (+16.7%) | 1,505.9 → 1,706.7 (+13.3%) |

Each entry gives 0.1.12 → 0.1.13 and the change relative to 0.1.12.
Each device ran at 100 MIPS. Each cipher and version used a fresh session
with five cold, five warm and five resumed connections. We timed a 256 KiB
upload and a 256 KiB download separately on each connection. The server
verified the upload before acknowledging it and the client checked the
download as it arrived. All 120 connections passed, including 40 resumptions
and 60 MiB of data checked across both directions.

Rates include NetLib and loopback I/O and exclude connection setup.
For each direction we divided 256 KiB by elapsed Palm seconds and took
the median of 15 rates. Gains use unrounded rates. The summary also
gives pooled rates from total bytes divided by total elapsed time.

[Samples in ticks](arm-transfer-samples.csv) · [Rates and ranges](arm-transfer-summary.csv) ·
[Build and fixture hashes](arm-transfer-metadata.json) ·
[Transfer fixture](../2026-12-03-arm-aes-record/tls-bandwidth-fixture.patch)

The [0.1.13 release](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.13) separately reports ARM
handshake timings with profiling disabled. Its benchmark ZIP contains
the raw handshake samples, server records and CPU validation logs.
