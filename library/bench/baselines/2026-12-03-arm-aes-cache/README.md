# Reusing the AES-GCM key schedule and GHASH tables

The baseline is `7f8df49`, which already makes one native call per record.
The candidate expands each AES traffic key once and reuses its GHASH
multiplication tables. Both builds ran on the CloudpilotEmu Tungsten E2
(PXA255) and Palm TX (PXA270) at 100 MIPS. These results describe the
emulator models. There are no physical-device timings in this series.

## TLS connections with 128-byte records

Each connection sent 256 records in each direction. OpenSSL's record
headers confirmed the count and the ciphertext length for all 92,160
application records across both builds. The server checked each upload,
and the Palm client checked each download. Each cell below gives median
application throughput in KiB/s before and after reuse, across 15 connections.

| Suite | PXA255 upload | PXA255 download | PXA270 upload | PXA270 download |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.3 AES-128-GCM | 91.43 → 94.12 | 86.49 → 88.89 | 94.12 → 94.12 | 86.49 → 88.89 |
| TLS 1.3 AES-256-GCM | 88.89 → 91.43 | 84.21 → 86.49 | 88.89 → 91.43 | 84.21 → 86.49 |
| TLS 1.2 ECDHE-ECDSA/AES-128-GCM | 94.12 → 96.97 | 88.89 → 91.43 | 94.12 → 96.97 | 88.89 → 91.43 |

The Palm clock resolves 10 ms. In 11 of 12 comparisons the median improved
by one tick across a batch, and the TX TLS 1.3 AES-128 upload median held
at 340 ms. Dividing all bytes by all elapsed ticks gives gains of
1.6–2.9% across the 12 comparisons. [Samples and wire counts](tls-small-record-samples.csv) · [Medians, ranges and pooled rates](tls-small-record-summary.csv)

## Large TLS transfers

The client also uploaded and downloaded 256 KiB per connection on both
boards. Eight of twelve median rates held steady. Four improved by one
Palm timer tick (2.3–2.9%). Those four were TLS 1.3 AES-128 download on
the E2 (640 → 656 KiB/s) and uploads on the TX for TLS 1.3 AES-128
(674 → 692), TLS 1.3 AES-256 (582 → 595) and TLS 1.2 AES-128 (711 → 731).
This workload showed little consistent benefit from reusing the key.
[Bulk samples](tls-bandwidth-samples.csv) · [Medians and ranges](tls-bandwidth-summary.csv)

At 16,401 bytes the TLS 1.3 AES-128 application round trip fell from 60 to
50 ms on both boards. The other four suite/board medians held steady.
Of twelve TLS 1.3 handshake medians, only the TX warm AES-128 full open
changed, from 120 to 130 ms. The short-open and round-trip comparisons
reuse hash-matched baseline data. The 128-byte and 256 KiB tests used
fresh runs of both builds. The hostname, CA, cancellation, purge, session
isolation and TLS 1.2 resumption checks passed on both boards.
[Handshake and round-trip results](tls-summary.csv) · [Regression checks](tls-regressions.csv) · [Fixture and build provenance](tls-metadata.json)

## Offline AES-128-GCM timings

Pooled median microseconds per record, from five timed batches in each
of two runs per build and board. Each warm batch starts after a verified
first record. The first-record rows refill the raw key and rebuild the
tables on every timed call. The benchmark preallocates the context in both
cases, so first-record timings exclude the Palm allocator.

| Payload and key state | PXA255 seal | PXA255 open | PXA270 seal | PXA270 open |
| --- | ---: | ---: | ---: | ---: |
| 16 B, first record | 122.07 → 122.07 | 122.07 → 124.51 | 122.07 → 122.07 | 122.07 → 126.95 |
| 16 B, reused | 122.07 → 92.77 | 122.07 → 95.21 | 122.07 → 95.21 | 122.07 → 97.66 |
| 512 B, reused | 664.06 → 644.53 | 664.06 → 644.53 | 683.59 → 644.53 | 664.06 → 644.53 |
| 4 KiB, reused | 4,765.63 → 4,531.25 | 4,687.50 → 4,687.50 | 4,687.50 → 4,687.50 | 4,687.50 → 4,687.50 |
| 16 KiB, reused | 19,062.50 → 18,125 | 18,750 → 18,125 | 18,750 → 18,750 | 18,750 → 18,750 |

The 16-byte improvement repeated in both sessions on both boards.
Long-record timings varied more. The E2's two baseline 16 KiB seal
medians were 18,125 and 20,000 µs, compared with 18,125 µs in both
candidate sessions. Two preliminary sessions with a competing emulator
were excluded. The final candidate sessions ran individually. The archive
includes the independent SHA-256 and ChaCha20 timing controls.
[All 360 samples](offline-samples.csv) · [Per-run and pooled comparisons](offline-comparison.csv) · [Method and image hashes](offline-metadata.json)

## Native cost per record

These instruction counts include one ARM entry, encryption and
authentication. They exclude 68K marshalling and the Palm heap allocation.
Records use separate aligned buffers, a 96-bit nonce, 13 bytes of AAD
and a full tag. Both Unicorn CPU models produced the same counts.

| Key | Payload | Baseline | First record | Reused key | Reduction from baseline on reuse |
| --- | ---: | ---: | ---: | ---: | ---: |
| AES-128 | 16 B | 8,225 | 7,661 | 5,141 | 37.5% |
| AES-128 | 512 B | 63,157 | 62,593 | 60,073 | 4.9% |
| AES-128 | 16 KiB | 1,820,981 | 1,820,417 | 1,817,897 | 0.17% |
| AES-256 | 16 B | 9,740 | 9,108 | 5,933 | 39.1% |
| AES-256 | 512 B | 76,948 | 76,316 | 73,141 | 4.9% |
| AES-256 | 16 KiB | 2,227,604 | 2,226,972 | 2,223,797 | 0.17% |

Moving from the first record to a subsequent record saves 2,520 instructions
for AES-128 and 3,175 for AES-256 at each measured size. Even the first
call saves work against the baseline because the retained tables persist
at the end of that call. Across all 288 stack comparisons, the largest
stack reservation was 592 bytes and the deepest access was 264 bytes for
all three modes. [Counts by direction, alignment and buffer layout](instructions.csv) · [Stack measurements](stack.csv)

## Memory and correctness

Each encryption or decryption key takes a 756-byte context with room for
60 AES round-key words, two 256-byte GHASH tables and a four-byte key-length
marker. Palm allocates 759 bytes to allow for alignment. That is 1,518 bytes
for a bidirectional session and up to 3,036 bytes per engine, plus allocator
overhead. Allocation happens on the first eligible record. An allocation
failure selects the uncached single-call path for that key installation.
Rekey, free, ARM disable and engine shutdown wipe and release the context.

The traffic key determines the GHASH subkey `H = AES_K(0)`. Each record
still derives its own counter and tag mask from its nonce and starts its
GHASH accumulator at zero. Decryption authenticates the ciphertext before
writing plaintext. [NIST SP 800-38D, sections 5.3 and 7](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

The native image grew from 59,532 to 60,244 bytes (+712) and the full ARM
PRC from 708,339 to 710,003 bytes (+1,664). The host, TI925T, PXA255 and
PXA270 each passed 117 cache-specific cases, 814 whole-record cases and
340 streaming cases. The native write trace checked that authenticated
and rejected records leave a prepared context untouched. The bridge tests
also exercised two interleaved sessions, key and object replacement, a
forged first record, allocation failure, fallback and erasure on release.
The complete `make check` and `make -C library test-arm` suites passed.
A separate host build with undefined-behavior traps passed all three AES
test groups. The Browser profile passed the E2 startup and TLS 1.2/1.3
engine self-tests with the same native image.
[Oracle tests](../../../tests/crypto_oracle_test.py) · [Palm key-lifecycle tests](../../../tests/aes_gcm_cache_bridge_test.py)

## Reproduction

Build the baseline and candidate in turn and save each native image,
full ARM library and matching offline benchmark PRC. Use the project's
Unicorn test environment to reproduce the instruction and stack counts.

```sh
make -C library test-prc benchmark-palm
bench=library/bench/baselines/2026-12-03-arm-aes-cache
python3 "$bench/count-records.py" baseline.bin candidate.bin
python3 "$bench/count-records.py" --stack baseline.bin candidate.bin
```

Use the same saved board session for each before/after run. The small-record
fixture patch applies to the benchmark client and OpenSSL server. The
earlier 256 KiB fixture exercises larger transfers. [Palm benchmark instructions](../../README.md) · [Small-record fixture](tls-small-record-fixture.patch) · [256 KiB fixture](../2026-12-03-arm-aes-record/tls-bandwidth-fixture.patch)
