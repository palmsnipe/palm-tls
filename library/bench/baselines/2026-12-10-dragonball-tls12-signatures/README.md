# Repeat TLS 1.2 opens on the m515

Reusing a successful issuer signature check saved **900 ms (17.7%)**
on the median repeat full TLS 1.2 open compared with
[v0.1.15](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.15).
All six repeat opens took 4,150–4,190 ms with the change, compared with
5,060–5,080 ms in the published Full 68K library. Cold TLS 1.2 opens
had the same median. The two TLS 1.3 ranges overlap in each condition.

| Full open | Samples per build | v0.1.15 median | Candidate median |
| --- | ---: | ---: | ---: |
| TLS 1.2, P-256, repeat | 6 | 5,075 ms | 4,175 ms |
| TLS 1.2, P-256, cold | 6 | 6,850 ms | 6,850 ms |
| TLS 1.3, X25519, repeat | 10 | 3,200 ms | 3,180 ms |
| TLS 1.3, X25519, cold | 10 | 6,180 ms | 6,175 ms |

CloudpilotEmu ran Palm OS 4.1 at 1× DragonBall speed. Each build ran
twice on fresh copies of one m515 session with the same benchmark PRC,
local OpenSSL server, ECDSA chain and eight trust anchors. The timer
includes engine loading and the handshake, excluding TCP connection
setup and subsequent application I/O. Each cold sample follows a purge.
The repeat uses the same hostname and certificate in the same slot with
the engine resident. Medians pool individual 100 Hz samples. The TLS 1.2
timer measures the entire open and has no separate signature phase.

All 64 timed opens verified the peer, negotiated AES-128-GCM without
resumption and exchanged encrypted data. The standard suite also
rejected eight TLS 1.3 connections with a wrong hostname or untrusted
issuer. These are emulator measurements. Server latency, chain length
and certificate changes can affect the savings on a real connection.

[Samples](samples.csv) · [Ranges and medians](summary.csv) ·
[Comparisons](comparison.csv) · [Server results](connections.csv) ·
[Input and output hashes](provenance.json)

## What the client reuses

The 68K TLS 1.2 engine still creates a fresh context and loads the
caller's CA store for every connection. Only after finding an issuer
can wolfSSL reuse a successful ECDSA/SHA-256 check. Its digest covers
the exact signed certificate bytes, issuer public key, signature and
their lengths. The server certificate can match under a different CA
bundle only if the new path supplies the same issuer key. The client
still checks certificate policy, dates, hostname and the server's live
`ServerKeyExchange` signature on each full handshake.

Up to four digests fit in 130 bytes of existing storage per slot, shared
with the mutually exclusive pinned TLS 1.3 ALPN buffer. The 68K compiler
measured the same 1,758-byte slot and 3,998-byte library state, with a
four-byte pointer added to the active certificate manager (148 to 152
bytes). No trust store is retained for this optimization. A hostname
change, leaving CA-store mode, opt-out, cancellation, terminal handshake
failure or engine unload clears the entries.

The measured candidate is 647,943 bytes, 786 bytes larger than the
published PRC. With the same local toolchain, both Full and Modern
68K packages grew by 750 bytes. Only TLS 1.2 code and relocations
changed. TLS 1.1 and TLS 1.3 engine binaries and all ARM package
resources matched their local v0.1.15 builds. The small TLS 1.3 timing
differences are within run-to-run variation.

## Verification controls

A separate [stock-speed run](controls.json) made a successful cold and
repeat connection immediately before each rejection. All three attempts
failed during the handshake with zero load ticks and no application
data. The first test flipped the last bit of the leaf signature while
keeping the signed bytes, public key, hostname and trust store fixed.
OpenSSL independently rejected the altered certificate.

| TLS 1.2 rejection | wolfSSL error |
| --- | ---: |
| Corrupted certificate signature | −155 |
| Wrong hostname | −322 |
| Untrusted CA | −188 |

Five further full opens kept the engine resident. The first open after
the untrusted CA took 5,060 ms and the repeat took 4,200 ms. Enabling
`PALM_TLS_SESSION_NO_CONTEXT_REUSE` took 5,060 ms. The next two normal
opens took 5,090 ms and 4,170 ms. These individual observations are
consistent with clearing the cache on failure and bypassing both lookup
and insertion on opt-out. They are excluded from the comparison above.

## Reproduction

Build with `make check`. Follow the
[m515 runner instructions](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice with the published `PalmTLS68K.prc` and the local Full 68K build.
Give each run a new output directory. Set `REUSE_FIXTURE` to the first
run's fixture directory for the second run. Pool the raw measurements
by build, protocol and cold or repeat state.

For the additional [verification controls](controls.py), keep the same
`M515_SESSION`, `CLOUDPILOT`, `REUSE_FIXTURE` and `CANDIDATE_PRC`.
Run from the repository root with a Python linked to OpenSSL 3. The
runner builds a separate client and server under `library/build/bench`
and uses loopback ports 25443–25445. Use a fresh `CONTROLS_DIR` for
each build of the harness. Keep the generated key material and saved
sessions private.

```sh
d=library/bench/baselines/2026-12-10-dragonball-tls12-signatures
python3 -B "$d/controls.py" prepare
python3 -B "$d/controls.py" run candidate "$CANDIDATE_PRC"
```
