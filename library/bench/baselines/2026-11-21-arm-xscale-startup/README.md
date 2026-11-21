# Cold trust setup and engine loading on XScale

Both libraries were built with the same local Palm toolchain. The baseline is
commit `a8e249d`, which includes direct P-256 signature verification. Each
build ran on identical saved Tungsten E2 (PXA255) and Palm TX (PXA270)
CloudpilotEmu sessions at 100 MIPS. The first cold open on the TX also
exercises cleanup of a work database present in the saved session.

| TLS 1.3 open, median | E2 baseline | E2 optimized | TX baseline | TX optimized |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 280 ms | 230 ms | 280 ms | 230 ms |
| Warm full | 120 ms | 130 ms | 120 ms | 120 ms |
| Resumed | 90 ms | 80 ms | 90 ms | 90 ms |

Each cell uses 15 unprofiled opens over three fresh emulator sessions.
The cold case purges the cached engine and trust context. Timing starts
after TCP connects and ends when TLS can carry application data. The local
server confirmed the same P-256 group, eight-root trust fixture,
ChaCha20-Poly1305 cipher, single ClientHello and expected resumption status.
All samples use the Palm clock at 10 ms resolution. The TX baseline is a
fresh measurement of the commit with the local compiler. The previous
release-toolchain comparison recorded a 290 ms TX cold median. On the E2,
the warm median moved up one timer tick and the resumed median moved down
one tick. Their means changed from 122 to 126 ms and from 90 to 83.3 ms,
respectively.

## Cold phase profile

| Phase, mean of 20 cold opens | E2 baseline | E2 optimized | TX baseline | TX optimized |
| --- | ---: | ---: | ---: | ---: |
| Trust setup | 67.5 ms | 53 ms | 69 ms | 53 ms |
| PEM conversion within trust setup | 28 ms | 11.5 ms | 29 ms | 11.5 ms |
| Certificate decoding within trust setup | 34 ms | 36.5 ms | 34.5 ms | 33 ms |
| Engine load | 64.5 ms | 38.5 ms | 71.5 ms | 40 ms |
| Database setup and segment allocation within engine load | 28.5 ms | 4 ms | 35 ms | 5 ms |

Two separate profiled sessions per board and build supplied ten cache-enabled
and ten cache-disabled cold opens. The ARM TLS 1.3 engine now decodes runs
of complete public Base64 quartets into the caller's DER buffer with a single
native call. wolfSSL resumes at the first unconsumed byte and handles padding,
unusual whitespace, short buffers and invalid data. Anchor parsing and date
validation still run for the whole cold bundle.

The ARM loader allocates read-only code segments using temporary OS storage-heap
features. The writable segment stays in dynamic RAM. The native bridge takes
ownership of the library database reference already opened by the loader.
If any code segment cannot use a storage feature, the loader releases its
partial allocation and uses the resource database for the entire engine.
Purging the cache frees the code storage and the writable segment.

## Dynamic heap

| Cold opens under heap pressure | E2 baseline | E2 optimized | TX baseline | TX optimized |
| --- | ---: | ---: | ---: | ---: |
| Highest sampled consumption during open | 124,216 B | 124,048 B | 124,248 B | 124,104 B |
| Free heap with first cold session open | 458,776 B | 458,936 B | 458,736 B | 458,880 B |

Both builds started each pressure run with 539,992 bytes free. Each board
completed five cold, five warm and five resumed connections per build. The
production probe sampled free heap before application I/O and confirmed the
storage backend on every cold open. The optimized build used four storage-heap
features on each board. A final purge released them all.

Separate diagnostic runs sampled free heap after library allocations and
successful resizes, writable segment allocation and relocation scratch
allocation. The optimized diagnostic also checked each feature allocation.
Peak sampled use was lower in every paired cold open. The TLS 1.3 writable
segment is 60,904 bytes in both builds. The largest
relocation scratch buffer changed from 63,052 to
63,046 bytes. The full ARM PRC grew by
1,272 bytes in storage.

## Verification

The ARM regression runs covered untrusted issuers, incorrect
hostnames, independent cooperative sessions, purge, cancelled opens, and
TLS 1.2 full and resumed connections. With a separate fixture, each board
rejected expired and future-dated anchors and then connected with valid
anchors. A TX fault-injection build simulated failure of the third storage
feature, exercised the database fallback under pressure, and verified
cleanup after purge. The Palm m515 regression exercised the 68K database
loader with TLS 1.3 and TLS 1.2. `make check` passed, including 41,195
differential Base64 tests for valid input, errors and output capacity.

[Timing summary](summary.csv) · [Unprofiled samples](samples.csv) ·
[Cold phase samples](startup-phases.csv) · [Live heap](heap.csv) ·
[Heap traces](heap-trace.csv) · [Build and fixture hashes](metadata.json)

To reproduce the allocation probe in a scratch source tree, apply the
[previous heap probe](../2026-11-20-arm-xscale-cold-verify/heap-probe.patch)
and the [storage checks](storage-probe.patch) to both builds. Apply the
[feature allocation observations](feature-heap-trace.patch) to the optimized
build. Compile the test app with `-DTEST_LOW_HEAP=1` and the matching
fixture's `handshake_vectors.inc`. Time the production PRCs separately.
