# Cold P-256 verification on Tungsten E2 and Palm TX

The optimized ARM library saved 30 ms on the median cold TLS 1.3 handshake
on each emulator. The baseline used the published v0.1.12 full ARM PRC.

| Unprofiled median | Tungsten E2 v0.1.12 | E2 optimized | Palm TX v0.1.12 | TX optimized |
| --- | ---: | ---: | ---: | ---: |
| Cold full, including engine and trust setup | 310 ms | 280 ms | 320 ms | 290 ms |
| Warm full | 140 ms | 130 ms | 140 ms | 130 ms |
| Resumed | 90 ms | 90 ms | 90 ms | 90 ms |

Each cell uses 15 opens over three fresh CloudpilotEmu sessions at 100 MIPS.
Timing starts after TCP connects and stops when TLS is ready for application
I/O. The cold case purges the engine and context before each open. Both
boards used the same eight-root trust bundle and ECDSA P-256 certificate.
The server confirmed TLS 1.3, P-256 key agreement, ChaCha20-Poly1305, one
ClientHello, and the expected resumption status for each timed connection.
The release toolchain reproduced every resource in the published baseline.
Each individual Palm timer sample has 10 ms resolution.

## Cold handshake profile

ECDSA verification had the largest mean baseline cost on both boards. On the
TX, verification, engine loading, and trust setup all had a 70 ms median.
These means use 20 cold opens per build and board from two separate profiled
sessions. Every cold open verified both the issuer signature on the leaf
certificate and the server's live TLS CertificateVerify.

| Profiled cold phase, mean | Tungsten E2 v0.1.12 | E2 optimized | Palm TX v0.1.12 | TX optimized |
| --- | ---: | ---: | ---: | ---: |
| Both signature checks | 73.5 ms | 42.0 ms | 72.5 ms | 38.0 ms |
| Certificate issuer signature | 39.0 ms | 22.5 ms | 37.5 ms | 21.0 ms |
| Live CertificateVerify | 34.5 ms | 19.5 ms | 35.0 ms | 17.0 ms |
| Trust setup | 67.5 ms | 69.0 ms | 68.5 ms | 68.5 ms |
| Engine load | 67.0 ms | 64.5 ms | 70.5 ms | 78.0 ms |

wolfSSL previously allocated generic curve parameters and working points and
converted verification scalars between 68K integers and the ARM request.
For a built-in P-256 public key the new path passes the digest and signature
straight to the existing ARM operations. It checks the affine public key,
checks both signature scalars against the curve order, and reuses the same
request for the final point comparison. Other curves and unsupported inputs
follow the existing verifier. Both checks still run on every cold connection.

Trust setup now accounts for the largest mean phase on the E2 and engine
loading on the TX. The TX engine-load mean rose by 7.5 ms in the profiled
runs. In the unprofiled runs it averaged 73.3 ms for both builds.

## Dynamic heap

A separate test app reserved memory until 539,992 bytes remained. Both
production binaries completed five cold, five warm, and five resumed opens
per board under this pressure. The work database was present on every cold
open. Free dynamic heap with the session open, before application I/O,
matched byte for byte at every corresponding cold sample.

To measure transient use, two additional builds sampled free heap immediately
after wolfSSL allocations and successful in-place resizes, after allocating
the writable engine segment, and after each relocation scratch allocation.
The test app recorded free heap immediately before each cold open and the
lowest sampled value during that open. These diagnostic runs were excluded
from the timing comparison.

| Five cold opens under pressure | Tungsten E2 v0.1.12 | E2 optimized | Palm TX v0.1.12 | TX optimized |
| --- | ---: | ---: | ---: | ---: |
| Highest sampled consumption | 124,208 B | 124,208 B | 124,240 B | 124,240 B |
| wolfSSL allocations or in-place resizes per cold open | 299 | 287 | 299 | 287 |

Both TLS 1.3 engines have a 60,892-byte writable segment and allocate at
most 63,052 bytes of temporary relocation scratch. The full ARM PRC grew by
1,264 bytes in storage. Its 63,444-byte native ARM crypto image is
byte-identical to v0.1.12.

## Validation and evidence

The profiled sessions checked hostname and trust rejection, context ownership,
purging, opening cancellation, cooperative session isolation, and TLS 1.2
full and resumed handshakes. A separate P-384/SHA-384 certificate fixture
completed ten full and five resumed opens on each board using the optimized
build. `make check` passed. The host tests cover signature verification with
short, 256-bit, and longer digests, an altered digest, out-of-range signature
values, an off-curve public key, and native error handling.

[Timing summary](summary.csv) · [Unprofiled opens](samples.csv) ·
[Cold phase samples](phase-samples.csv) · [Open-session heap](heap-samples.csv) ·
[Allocation traces](heap-trace.csv) · [Build, emulator and fixture hashes](metadata.json)

The [heap probe](heap-probe.patch) applies to either source tree. For a
diagnostic build, apply it and compile the release benchmark with
`-DTEST_LOW_HEAP=1` and the matching fixture's `handshake_vectors.inc`.
Use the production libraries and the standard release benchmark for timings.
