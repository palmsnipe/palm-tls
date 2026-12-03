# AES-GCM on the Tungsten E2 and Palm TX

Compared with commit `7d13891`, the ARMlet uses 13.3% fewer instructions
for an aligned 16 KiB AES-128-GCM record and 11.9% fewer for AES-256-GCM.
At a one-byte request offset the reductions reach 24.2% and 25.0%.
Encryption and decryption gave the same instruction counts on the PXA255
and PXA270 models. The native image shrank from 60,908 to 57,116 bytes.
[Full instruction counts](instructions.csv) · [Build and session hashes](offline-metadata.json)

| Aligned record | AES-128 before | AES-128 after | Fewer instructions | AES-256 before | AES-256 after | Fewer instructions |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 B | 12,001 | 9,215 | 23.2% | 13,811 | 10,776 | 22.0% |
| 512 B | 78,217 | 66,782 | 14.6% | 93,419 | 81,115 | 13.2% |
| 4 KiB | 563,865 | 488,043 | 13.4% | 675,835 | 594,664 | 12.0% |
| 16 KiB | 2,228,940 | 1,932,363 | 13.3% | 2,672,686 | 2,355,400 | 11.9% |

GHASH now processes two nibbles in each reduction step. One 256-byte table
persists in the request next to the aligned round keys. The accumulator
uses its zero row between calls. The ARMlet builds the second table on
the stack at each call and wipes it afterwards. Key expansion writes the
schedule directly into the request, and MixColumns reuses a rotated XOR
across all four lanes. Data transfers still use START, up to 512 bytes
per UPDATE, and FINAL. A 16 KiB record requires 34 native calls.

The lowest stack pointer reached 592 bytes below native entry in both
builds. The deepest byte read or written moved from 532 to 512 bytes.
The earlier two-table prototype touched 756 bytes. The probes cover both
key sizes, both directions, all four request offsets, full and partial
updates, and AAD up to 516 bytes. [Stack probes](stack.csv) · [Earlier prototype](../2026-12-03-arm-xscale#other-trials-against-the-same-baseline)

The host, TI925T, PXA255 and PXA270 each passed 340 AES-GCM oracle records,
including requests copied to a different alignment between native calls,
repeat finalization, and the original zero-length key field for AES-128.
Malformed commands preserved every request byte. A separate host run
with undefined-behavior checks passed all 340 records. A 512 MiB + 1 byte
host stream also matched OpenSSL's authentication tag, exercising the high
word of the final bit length. [AES-GCM oracle](../../../tests/crypto_oracle_test.py)

## Offline AES-128-GCM timings

Each cell gives the median microseconds per record across ten timed batches
from two fresh CloudpilotEmu sessions at 100 MIPS. The benchmark exercises
the 68K-to-ARM calls, request copies, 13 bytes of AAD and tag generation.
All measured sizes improved on both boards. TX had wider run-to-run
variation. [Raw Palm samples](offline-samples.csv) · [Individual run medians and pooled comparisons](offline-comparison.csv)

| Record | Operation | E2 before | E2 after | TX before | TX after |
| ---: | --- | ---: | ---: | ---: | ---: |
| 16 B | Encrypt | 156.25 | 126.95 | 161.13 | 131.84 |
| 16 B | Decrypt | 156.25 | 131.84 | 158.69 | 131.84 |
| 512 B | Encrypt | 820.31 | 703.13 | 859.38 | 791.02 |
| 512 B | Decrypt | 820.31 | 703.13 | 859.38 | 761.72 |
| 4 KiB | Encrypt | 5,781.25 | 5,000.00 | 6,093.75 | 5,546.88 |
| 4 KiB | Decrypt | 5,781.25 | 5,000.00 | 6,093.75 | 5,781.25 |
| 16 KiB | Encrypt | 22,500.00 | 20,000.00 | 24,375.00 | 21,875.00 |
| 16 KiB | Decrypt | 22,500.00 | 19,687.50 | 24,375.00 | 21,875.00 |

## Authenticated application transfers

The client wrote 16,401 bytes and read a transformed response of the same
length over one TLS connection, crossing the 16 KiB record limit in each
direction. The server verified the complete request and the client verified
every response byte. Each median below covers 15 transfers including the
network and cooperative I/O waits. Palm's clock resolves 10 ms.
[Bulk transfer samples](tls-bulk-samples.csv) · [Fixture and build hashes](tls-metadata.json)

| Protocol and cipher | E2 before | E2 after | TX before | TX after |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.3 AES-128-GCM | 70 ms | 60 ms | 60 ms | 60 ms |
| TLS 1.3 AES-256-GCM | 70 ms | 70 ms | 80 ms | 60 ms |
| TLS 1.2 AES-128-GCM | 60 ms | 50 ms | 60 ms | 50 ms |

On each board, with five samples per case and build, TLS 1.3 cold, warm
and resumed open medians were 240, 130 and 90 ms for AES-128-GCM and
270, 160 and 130 ms for AES-256-GCM. Both builds gave the same medians.
The fixture also checked certificate and hostname rejection, cancellation,
session isolation and full and resumed TLS 1.2. [Open samples](tls-open-samples.csv) · [Medians and ranges](tls-summary.csv) · [Regression results](tls-regressions.csv)

## Reproduction

Build each revision with the same compiler and save its
`library/build/palm/armc0001.bin` as `baseline.bin` or `candidate.bin`.
The counter exercises both XScale models, checks output and tags against
Node's OpenSSL AES-GCM, and includes START, all UPDATE calls, and FINAL.
Use the Python environment with the project's pinned Unicorn dependency.

```sh
make -C library test-prc benchmark-palm
bench=library/bench/baselines/2026-12-03-arm-aes-gcm
python3 "$bench/count-aes.py" baseline.bin candidate.bin
python3 "$bench/count-aes.py" --stack baseline.bin candidate.bin
make check
make -C library test-arm
```

For the offline Palm measurements, run each matched library and benchmark
PRC twice with `library/bench/run-emulator.py`, the same device session
and `--mips 100`. The bulk fixture adds a checked bidirectional exchange
to the release benchmark client and local server. For its TLS 1.2 run,
select `palmTlsProtocolTls12` and `HANDSHAKE_TLS12_PORT` in the benchmark
client. These timings come from emulation. Physical XScale cache and
pipeline behavior can affect the result. [Bulk fixture patch](tls-bulk-fixture.patch) · [Palm benchmark instructions](../../README.md)
