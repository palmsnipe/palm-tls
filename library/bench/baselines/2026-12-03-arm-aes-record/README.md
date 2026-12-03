# Single-call AES-GCM on the Tungsten E2 and Palm TX

Moving a TLS record into one ARM call improved median TLS 1.3 AES-128-GCM
upload throughput from 640 to 692 KiB/s and download throughput from 610
to 640 KiB/s on both emulated boards. The baseline is commit `5efde41`.
Both builds used ARMv4T code and the same saved sessions at 100 MIPS.
Physical PXA255 and PXA270 timing remains unmeasured.

## TLS application throughput

The client uploaded and downloaded 256 KiB in separate timed intervals
over the same connection. The server verified the uploaded bytes before
acknowledging them, and the Palm client checked the downloaded bytes.
Both sides ran against a local OpenSSL fixture. Each median covers 15
connections per board, build and suite. The Palm clock resolves 10 ms.
The E2 and TX produced the same medians, with some differences in their
sample ranges. [Bandwidth samples and ranges](tls-bandwidth-summary.csv)

| Cipher suite | Upload before → after (KiB/s) | Gain | Download before → after (KiB/s) | Gain |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.3 AES-128-GCM/SHA-256 | 640.0 → 691.9 | 8.1% | 609.5 → 640.0 | 5.0% |
| TLS 1.3 AES-256-GCM/SHA-384 | 544.7 → 581.8 | 6.8% | 522.4 → 556.5 | 6.5% |
| TLS 1.2 ECDHE-ECDSA/AES-128-GCM | 673.7 → 731.4 | 8.6% | 609.5 → 640.0 | 5.0% |

Of twelve TLS 1.3 handshake medians, only the TX warm AES-128 full open
moved, from 130 to 120 ms. Both builds spanned 120–130 ms in that case.
Of six 16,401-byte application round-trip medians, the E2 AES-256 result
went from 70 to 60 ms and the others held steady. These short comparisons
reuse the previous run's baseline after matching the full PRC and fixture
hashes. The 256 KiB transfers and offline record tests used fresh runs of
both builds. [Handshake and round-trip results](tls-summary.csv) · [Fixture and baseline provenance](tls-metadata.json)

## Offline AES-128-GCM

These are median microseconds per record, pooled across five timed batches
in each of two fresh sessions per build and board. The benchmark checks
the candidate's output against OpenSSL and uses separate, four-byte-aligned
record buffers. Both builds include their 68K marshalling. The candidate
also verifies the supplied decrypt tag inside the timer. The archived
baseline checks its computed tag after timing. [Run medians and pooled comparisons](offline-comparison.csv) · [Raw samples](offline-samples.csv)

| Record | E2 seal, before → after | E2 open, before → after | TX seal, before → after | TX open, before → after |
| ---: | ---: | ---: | ---: | ---: |
| 16 B | 129.39 → 119.63 | 129.39 → 122.07 | 131.84 → 122.07 | 131.84 → 122.07 |
| 512 B | 703.13 → 664.06 | 703.13 → 683.59 | 761.72 → 712.89 | 742.19 → 693.36 |
| 4 KiB | 5,000.00 → 4,687.50 | 5,000.00 → 4,687.50 | 5,312.50 → 5,078.13 | 5,312.50 → 5,156.25 |
| 16 KiB | 19,375 → 18,125 | 20,000 → 18,125 | 21,250 → 19,375 | 20,625 → 20,000 |

## Native record cost

The 68K bridge now supplies the addresses of the input, output and AAD.
A 16 KiB seal or open uses one native call, down from 34, and avoids
copying 16 KiB into the request and another 16 KiB back out. The ARMlet
builds both GHASH tables once, keeps the nonce part of the first AES round
outside the counter loop, and erases its key copy and workspace. On open
it authenticates the ciphertext before writing to the destination.

| Aligned record | Calls before → after | AES-128 baseline | AES-128 seal / open | AES-256 baseline | AES-256 seal / open |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 B | 3 → 1 | 9,215 | 8,225 / 8,270 | 10,776 | 9,740 / 9,785 |
| 512 B | 3 → 1 | 66,782 | 63,157 / 63,202 | 81,115 | 76,948 / 76,993 |
| 4 KiB | 10 → 1 | 488,043 | 460,085 / 460,130 | 594,664 | 562,580 / 562,625 |
| 16 KiB | 34 → 1 | 1,932,363 | 1,820,981 / 1,821,026 | 2,355,400 | 2,227,604 / 2,227,649 |

Unicorn produced the same native ARM instruction counts on both CPUs. The
table uses aligned, separate buffers and 13 bytes of AAD. At 16 KiB, an
input offset of one byte with an aligned request and destination reduces
the saving to 2.85% for AES-128 and 3.03% for AES-256. The baseline
copied such payloads into its aligned request. The instruction counts
exclude the 68K copies and `PceNativeCall` overhead. [Counts by direction, alignment and aliasing](instructions.csv)

The native image grew from 57,116 to 59,532 bytes and the full ARM PRC
from 705,727 to 708,339 bytes. The 816-byte workspace fits in the existing
request. Peak native stack reservation remained 592 bytes and the deepest
stack byte touched fell from 512 to 264 bytes. The probes cover both
key sizes and directions, all request offsets, 513-byte records, and
0, 13 or 516 bytes of AAD. [Stack probes](stack.csv)

## Validation and reproduction

The host, TI925T, PXA255 and PXA270 each passed 814 whole-record cases and
340 streaming cases. The whole-record oracle checks both key sizes,
partial blocks, empty inputs, the 64 KiB limits, independent buffer
alignments, exact and partial overlap, truncation and tag rejection.
Both `make check` and `make -C library test-arm` passed. Separate host
checks with undefined-behavior instrumentation passed the same AES cases.
[Oracle tests](../../../tests/crypto_oracle_test.py)

Build each revision with the same production toolchain. Save its
`library/build/palm/armc0001.bin`, `library/build/palm/PalmTLSArm.prc`
and `library/build/bench/PalmTLSBench.prc` before switching builds. The
instruction counter and stack probe take the two native images in order.
Use the Python environment with the project's pinned Unicorn dependency.

```sh
make -C library test-prc benchmark-palm
bench=library/bench/baselines/2026-12-03-arm-aes-record
python3 "$bench/count-records.py" baseline.bin candidate.bin
python3 "$bench/count-records.py" --stack baseline.bin candidate.bin
```

Run each matched benchmark and library PRC twice per board with
`library/bench/run-emulator.py`, the same saved session and `--mips 100`.
The bandwidth fixture patch adds the verified upload and download to the
release benchmark and OpenSSL server. For TLS 1.2, select
`palmTlsProtocolTls12` and `HANDSHAKE_TLS12_PORT` in the benchmark client.
[Bandwidth fixture](tls-bandwidth-fixture.patch) · [Build and emulator hashes](offline-metadata.json) · [Palm benchmark instructions](../../README.md)
