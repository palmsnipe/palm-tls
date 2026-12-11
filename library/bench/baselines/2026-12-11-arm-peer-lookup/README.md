# Avoiding a second leaf decode on Palm OS ARM

When a server sends one certificate, wolfSSL normally decodes it to
look for an exact trusted peer. If none matches, wolfSSL discards that
decode and processes the certificate again for CA verification.

The ARM builds now check the 11 trusted-peer buckets before the first
decode. With every bucket empty, no exact match is possible. The
verified parse, issuer signature check, hostname and date checks, and
live handshake signature check still run. No certificate or verification
result is cached by this change.

The shortcut runs in the 68K code under PACE. It requires a certificate
manager, peer verification enabled, no verification callbacks and a
single certificate. A populated peer table or a longer presented chain
keeps the original flow. The build guard excludes threaded, asynchronous
crypto, nonblocking OCSP and `OPENSSL_EXTRA` configurations.

## TLS 1.3 opens

Mean time in milliseconds on cp-uarm at 100 MIPS, compared with
`96ebf87`. The clock ticks every 10 ms. Timing starts after TCP connect
and ends at TLS handshake completion. Cold opens include engine loading.
Application exchange and close are checked separately.

| Open | Tungsten E2 (PXA255) | Time saved | Palm TX (PXA270) | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 202.33 → 194.83 | 3.71% | 205.00 → 199.00 | 2.93% |
| Warm full | 90.33 → 81.83 | 9.41% | 90.50 → 81.00 | 10.50% |
| Resumed | 57.50 → 57.83 | −0.58% | 58.17 → 57.83 | 0.57% |

Each cell compares 60 opens per build. All eight warm medians fell
from 90 to 80 ms. Cold means fell in all eight comparisons, with three
medians down one tick and five unchanged. Resumptions skip the certificate
phase. All eight resumed medians stayed at 60 ms. The small differences
in their pooled means are within one tick. Percentages use unrounded
times. These are emulator measurements.

The Full ARM library used P-256 ECDHE, `TLS_AES_256_GCM_SHA384` and eight
trust anchors. The four issuer/server key pairs were RSA-2048/P-256,
RSA-4096/P-256, RSA-2048/RSA-2048 and P-256/P-256. Each server presented
only its leaf. For each board, build and fixture, three sessions each
contributed five cold, five warm and five resumed opens.

The baseline comes from the [P-256 key generation study](../2026-12-11-arm-p256-keygen).
We re-extracted the 360 observations from its 24 guest backups and
checked them against the archive and server logs. The candidate ran in
24 fresh copies of the same board sessions with identical clients and
fixtures. No other emulator was running at any of the 48 launches.
The logs confirmed one ClientHello per open, 360 ECDSA and 120 RSA-PSS
handshake signatures, and 240 resumptions.
[Samples](handshake-samples.csv) · [Summaries](handshake-summary.csv) ·
[Per-fixture comparisons](handshake-comparison.csv) · [Run details and hashes](handshake-metadata.json)

## Certificate processing

A separate profile used the RSA-2048/P-256 fixture and
`TLS_AES_128_GCM_SHA256`. Across 20 full opens per board and build, the
mean certificate phase fell from **21.5 to 12.5 ms** on the E2 and
**21.5 to 14.0 ms** on the TX. Signature time is counted separately.
Every full open recorded one issuer check and one live `CertificateVerify`
check. The ten resumed opens per board and build recorded neither.
All four sessions passed the TLS 1.2 full and resumed, trust, hostname,
purge, cancellation and cooperative slot isolation checks.
[Phase samples](certificate-profile.csv) · [Profile checks](profile-checks.json)

## Verification and size

The [host test](../../../tests/peer_lookup_test.py) compiles the patched
lookup guard and following leaf call in eight configurations. It checks
each bucket, exact hits and misses, callbacks, verification settings,
chains and error propagation.

The [peer controls](peer-controls.py) apply a [test-only patch](peer-controls.patch)
to a private copy of the release benchmark. All four runs produced the
same [13 outcomes](peer-checks.json). For both TLS 1.3 and TLS 1.2,
the client accepted the CA-signed leaf, exact trusted peer, two-certificate
chain and valid retry. It rejected a different valid certificate for the
same key and hostname in exact-peer mode (−188) and an expired leaf in
CA mode (−151). A TLS 1.2 certificate with an invalid DER sequence tag
failed with −140 before key exchange. No rejected connection sent
application data.

On each board, the candidate also rejected a one-bit RSA issuer signature
change after a warm connection and accepted the original certificate on
retry. Browser completed ten full and five resumed RSA opens on each board.
[Browser and invalid-signature checks](smoke-checks.json)

Full ARM grew 256 bytes to 706,583. Modern grew 172 bytes, TLS13 and
Browser each grew 88. Moving the 32-byte Browser trust-loading wrapper
to another segment leaves the largest segment at 64,996 of 65,000 bytes.
The 52,380-byte native image and all 68K package resources are unchanged.

## Reproduction

Build `96ebf87` and the candidate with `make bootstrap`, `make check` and
`make -C library profiles`. Save each Full ARM PRC and set `before` and
`after` to their paths. Run `make -C library test-arm` on the candidate.

Follow the [four-fixture procedure](../2026-12-10-arm-import/README.md#reproduction)
with both Full PRCs. Change `('mixed4096', 1, '0403')` to
`('mixed4096', 3, '0403')` to run every fixture three times. For the
[profile](../../README.md#full-and-resumed-tls-13-handshakes), use the
mixed RSA-2048/P-256 fixture and AES-128-GCM. Use the RSA-2048 server
fixture for Browser. Repeat the [one-bit signature test](../2026-12-11-arm-rsa-cert-cache/README.md#reproduction)
with the candidate Full PRC.

For the peer controls, run from the candidate root with the Palm
toolchain, OpenSSL and a TLS 1.3 capable Python on the path. Export
`CP_UARM` pointing to the emulator and `E2_SESSION` and `TX_SESSION`
pointing to initialized session images. The two PRCs share one native
image. Keep generated test keys and guest backups private.

```sh
study=library/bench/baselines/2026-12-11-arm-peer-lookup
work="$(mktemp -d)/peer"
python3 -B "$study/peer-controls.py" "$work" "$before" prepare
python3 -B "$study/peer-controls.py" "$work" "$before" baseline
python3 -B "$study/peer-controls.py" "$work" "$after" candidate
cat "$work/peer-checks.json"
```
