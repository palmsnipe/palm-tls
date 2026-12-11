# Reusing RSA issuer signature checks on ARM

The dedicated ARM TLS 1.3 engine can reuse a successful RSA PKCS#1 v1.5
signature check with SHA-256 when it sees the same certificate again.
The issuer must first be selected from the current trust configuration.
The SHA-256 cache key covers both algorithm identifiers, the lengths and
contents of the signed bytes, the issuer public key and the signature.
ECDSA/SHA-256 shares the existing four entries. Unsupported algorithms,
nonempty decoded parameters and cache-key hash failures take the ordinary
verification path. A failed check never populates the cache.

## Repeat full TLS 1.3 opens

Median elapsed milliseconds compared with `1e0c1ff`. Each measurement
uses the Full ARM library with context reuse enabled and ticket
resumption disabled for the repeat full open.

| Issuer / server key | Samples per build and board | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: | ---: |
| RSA-2048 / P-256 | 15 | 120 → 100 | 120 → 100 |
| RSA-2048 / RSA-2048 | 15 | 120 → 110 | 130 → 110 |
| RSA-4096 / P-256 | 5 | 150 → 100 | 150 → 100 |
| P-256 / P-256 | 15 | 100 → 100 | 100 → 100 |

For the P-256 server, elapsed time fell by 16.7% with an RSA-2048 issuer
and 33.3% with an RSA-4096 issuer. For each RSA-issued chain on each
board, every repeat full open finished faster than the fastest baseline
sample. Cold and resumed medians were unchanged across all four chains
on both boards.

The unprofiled client ran five sets of cold full, warm full and resumed
connections per emulator session, purging the cache before each set.
The Palm clock measures from a connected TCP socket through handshake
completion, including cold engine loading. It excludes application data
and close. The client used eight trust anchors per fixture, P-256 key
agreement and `TLS_AES_256_GCM_SHA384`. All 600 connections passed
the application exchange. Server logs confirmed a single ClientHello
per open, 280 ECDSA and 120 RSA-PSS live signatures, and 200 resumptions.

These are 100 MIPS cp-uarm measurements with 10 ms guest ticks. The
baseline and candidate ran in separate batches with identical fixtures
and private copies of the same device images. Other emulator sessions
ran on the host during parts of the test. Some Palm TX samples ran
long, so the table reports medians. All observations are retained.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparison](handshake-comparison.csv) · [Provenance](handshake-metadata.json)

## Verification controls

A separate profiled run used the RSA-2048 issuer and P-256 leaf with
`TLS_AES_128_GCM_SHA256`. Each build ran five samples per board and case
with context reuse enabled and disabled. The issuer phase includes cache
lookup. Its call count measures entries to the verification wrapper,
including cache hits. The server and client both recorded one live
`CertificateVerify` per full handshake and none on resumption.
[Signature timings](signature-profile.csv) · [Regression checks](profile-checks.json)

| Mean issuer phase in ms | Tungsten E2 | Palm TX |
| --- | ---: | ---: |
| Cold full | 26 → 30 | 26 → 28 |
| Warm full, reuse disabled | 18 → 20 | 20 → 20 |
| Warm full, reuse enabled | 20 → 0 | 20 → 2 |

Zero means that no tick elapsed in the measured interval. On a miss,
the client hashes the public inputs and verifies the certificate. The
small cold phase increase is below one guest tick per open. Disabling
context reuse removes the repeat-handshake benefit. The checks also
covered changes to trust and hostname, purge, cancellation, independent
slots and full and resumed TLS 1.2 handshakes.

For the [negative control](controls.json), each board opened two full
connections to the same server, with confirmed context reuse on the
second. The server flipped one bit in the certificate signature on
the third connection. Both clients returned a fatal `bad_certificate`
alert before application data. Both reported Palm status 7 and wolfSSL
error `-155`. A fourth connection with the original certificate succeeded
with a fresh context. Tickets were disabled.

## Package impact

Full ARM grew by 56 bytes to 704,047. Modern and TLS13 each grew by
60 bytes. The 51,676-byte native image is identical. The change is in
the dedicated TLS 1.3 engine that calls it. No extra cache entries or
public API changes were needed. All resources of ARM Browser and the
three standalone 68K libraries match the baseline.

## Reproduction

Run `make check` at `1e0c1ff` and save the Full ARM library as
`baseline.prc`. Run `make check` and `make -C library test-arm`
with the candidate. Use the
[four-chain procedure](../2026-12-10-arm-import/README.md#reproduction)
with both PRCs and initialized E2 and TX sessions. It generates fresh
test keys. Keep those and the emulator backups in private storage.

For the [profile comparison](../../README.md#full-and-resumed-tls-13-handshakes),
build `PalmTLSHandshakeBench.prc` with the mixed fixture's
`handshake_vectors.inc` and use its RSA fixture server on ports
19443–19445 with P-256 and AES-128-GCM. Run once per build and board
with `--mips 100`. Inspect the results with
`handshake_results.py --signature-sources`.

To repeat the [signature corruption test](controls.py), use Python with
OpenSSL 3. Export `CP_UARM`, `E2_SESSION` and `TX_SESSION` and leave
loopback port 26477 free. From the repository root, run

```sh
study=library/bench/baselines/2026-12-11-arm-rsa-cert-cache
export CONTROLS_DIR="$(mktemp -d)/controls"
prc=library/build/palm/PalmTLSArm.prc
python3 -B "$study/controls.py" prepare "$prc"
python3 -B "$study/controls.py" run candidate "$prc"
python3 -B "$study/controls.py" check candidate
```
