# Reusing P-256 verification tables on the m515

A full TLS 1.2 handshake against the benchmark server checks two ECDSA
signatures. The issuer signs the certificate and the server signs the
ephemeral key exchange. Commit `51d4765` kept the precomputed multiples of
the most recent public key. Alternating between the two keys rebuilt both
tables on each connection. The new 68K verifier keeps the two most recently
used signers. A successful verification can install or promote a table.
Both affine coordinates must match, and each signature goes through the
full verification calculation.

## Stock m515 handshakes

Two runs per build used the same benchmark PRC, loopback server, eight-root
CA store and starting Palm OS 4.1 m515 image at 1× DragonBall speed in
CloudpilotEmu. One baseline run came from the previous benchmark and a
second used the identical `51d4765` library. The medians below include
engine loading and the full handshake. TCP setup and the encrypted
application exchange fall outside the measured interval.

| Full handshake | Samples per build | `51d4765` | Two tables |
| --- | ---: | ---: | ---: |
| TLS 1.2 P-256, cold | 6 | 7.410 s | 7.420 s |
| TLS 1.2 P-256, repeat | 6 | 7.290 s | 5.550 s |
| TLS 1.3 X25519, cold | 10 | 6.750 s | 6.740 s |
| TLS 1.3 X25519, repeat | 10 | 3.620 s | 3.620 s |

Repeat full TLS 1.2 handshakes took **23.9% less time**. The ranges were
7.260–7.310 s before and 5.540–5.570 s afterward. Cold connections started
with an empty engine. On same-host TLS 1.3 repeats the existing trust context
can reuse the certificate signature check, and the server's public point
table already fits in one slot. The guest clock ticks every 10 ms.

The server confirmed fresh sessions, AES-128-GCM, a single ClientHello and
an encrypted request on each successful connection. The client verified the
reply. Each run also rejected the TLS 1.3 wrong-host and wrong-CA controls.
[Guest timings](samples.csv) · [Input and output hashes](provenance.json)

## Comparison with published v0.1.13

The published full 68K PRC ran once with the same application, local server
and guest clock. Its SHA-256 matched the release manifest. The following
figures include the P-256 and X25519 optimizations since that release.

| Full handshake | v0.1.13 | Candidate | Time saved |
| --- | ---: | ---: | ---: |
| TLS 1.2, cold | 14.030 s | 7.420 s | 47.1% |
| TLS 1.2, repeat | 13.880 s | 5.550 s | 60.0% |
| TLS 1.3 X25519, cold | 7.450 s | 6.740 s | 9.5% |
| TLS 1.3 X25519, repeat | 4.000 s | 3.620 s | 9.5% |

The release supplied three cold and three repeat samples for TLS 1.2 and
five per condition for TLS 1.3. [Release comparison](release-comparison.csv)

## TLS 1.3 across two hostnames

The two TLS servers presented different P-256 leaf keys with different
hostnames, signed by one ECDSA issuer. In each pair the client purged
its cache, connected to the first host, closed that connection, and
connected to the second host with a fresh trust context. The server
confirmed the requested hostname through SNI and the X25519 key exchange.
The client verified both signatures and the encrypted reply each time.

| Median across three pairs per build | `51d4765` | Two tables |
| --- | ---: | ---: |
| First host, cold full handshake | 6.700 s | 6.730 s |
| Second host, full handshake | 6.520 s | 5.670 s |
| Second host, issuer signature | 1.790 s | 0.940 s |
| Second host, server CertificateVerify | 1.760 s | 1.770 s |

On the second hostname, the issuer's existing table saved 850 ms (13.0%
of the full handshake). The second leaf required its own table in both
builds. Wrong-host and untrusted-CA controls failed as expected.
[Per-connection timings](host-switch-samples.csv) · [Server observations](host-switch-server.csv)

## Linked verification and memory

On one TLS 1.2 engine, a sequence of four valid, distinct signatures
alternated between two deterministic keys. The baseline rebuilt a table
four times. The candidate built each table once. For the second issuer
signature, the verifier executed 2,076,385 instructions, down from
4,294,032. Peak stack for that call fell from 2,984 to 1,332 bytes.
On a miss, peak stack was 2,990 bytes. These measurements cover the
linked `PalmTlsP256Verify` operation and its callees after the caller
derives the two public scalars. [Linked profile](signers.csv)

The additional table occupies 1,024 bytes and the recency index occupies
two bytes per loaded 68K TLS 1.2 or TLS 1.3 engine. The full production
68K PRC grew from 644,613 to 646,925 bytes.

Both linked engines passed 222 double-scalar vectors and the projective
comparison checks. The cache tests validated every point in each slot,
including after a signature mismatch, a malformed point and eviction of
a third signer. They also exercised distinct keys sharing an X or Y
coordinate. Across 18 checks the baseline built 16 tables and the
candidate built nine. [Verification tests](../../../tests/p256_verify_68k_test.py)

## Reproduction

Use the [stock m515 runner](../2026-12-09-dragonball-private-p256/reproduce.sh)
from the repository root with a ready m515 session, the DragonBall emulator,
the full baseline and candidate 68K PRCs, and a fresh output directory.
The [preceding benchmark](../2026-12-09-dragonball-private-p256/README.md#reproduction)
lists the environment variables. To repeat with identical certificates,
set `REUSE_FIXTURE` to the first run's fixture directory.

To reproduce the linked alternating-signer profile, run
[profile-signers.py](profile-signers.py) with the baseline and candidate
TLS 1.2 ELFs, followed by the cross-toolchain's `m68k-none-elf-nm`.
It uses the same Unicorn environment as the linked verification tests.

For the two-host test, run [the host-switch fixture](reproduce-host-switch.py)
from the repository root with an OpenSSL-backed Python and the arguments
`--emulator EMULATOR --session IMAGE --baseline BASELINE_PRC
--candidate CANDIDATE_PRC --output NEW_DIRECTORY`. The fixture
[patch](tls13-host-switch.patch) applies to a private copy of the benchmark.
