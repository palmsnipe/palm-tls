# AES-GCM bulk processing on the PXA255 and PXA270

The baseline is `c68863c`, which already processes each record in one ARM
call and reuses the AES key schedule and GHASH tables. The candidate changes
only the `armc:1` resource in the library and the benchmark application.
The Tungsten E2 (PXA255) and Palm TX (PXA270) ran in CloudpilotEmu at
100 MIPS. These timings describe the emulator, with a 100 Hz Palm clock.
Physical XScale cache and pipeline costs remain unmeasured.

## TLS application throughput

Both builds ran fresh transfers against a local OpenSSL server. Each cell
shows the median before and after the change in KiB/s, with the gain in
parentheses. Each suite ran 15 connections per board and build. The client
uploaded and downloaded 256 KiB in separate timed intervals on the same
connection. The server checked the complete upload before acknowledging
it, and the client verified the downloaded bytes. Timings include TCP and
Palm NetLib, with the handshake outside both intervals.

| Suite | PXA255 upload | PXA255 download | PXA270 upload | PXA270 download |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.3 AES-128-GCM | 691.9 → 948.1 (+37.0%) | 640.0 → 853.3 (+33.3%) | 691.9 → 948.1 (+37.0%) | 640.0 → 853.3 (+33.3%) |
| TLS 1.3 AES-256-GCM | 581.8 → 775.8 (+33.3%) | 556.5 → 731.4 (+31.4%) | 581.8 → 775.8 (+33.3%) | 556.5 → 711.1 (+27.8%) |
| TLS 1.2 ECDHE-ECDSA/AES-128-GCM | 731.4 → 1024.0 (+40.0%) | 640.0 → 853.3 (+33.3%) | 731.4 → 1024.0 (+40.0%) | 640.0 → 853.3 (+33.3%) |

The pooled rates divide total bytes by total time over the 15 samples.
They give a second comparison at the Palm clock's 10 ms resolution.
[All 180 connections](tls-bandwidth-samples.csv) · [Medians and ranges](tls-bandwidth-summary.csv) · [Pooled and median gains](tls-bandwidth-comparison.csv) · [Application and server hashes](tls-metadata.json)

## Offline AES-128-GCM timings

The table gives median microseconds per record before and after the change,
including 68K marshalling. Each cell pools five timed batches from each of
two sessions. The first-record runs include key expansion and table setup
using preallocated storage. Warm batches start with a verified key context.

| Payload | PXA255 seal | PXA255 open | PXA270 seal | PXA270 open |
| --- | ---: | ---: | ---: | ---: |
| 16 B, first use | 122.07 → 112.30 | 124.51 → 112.30 | 122.07 → 109.86 | 126.95 → 112.30 |
| 16 B, warm | 92.77 → 81.79 | 95.21 → 83.01 | 95.21 → 83.01 | 97.66 → 83.01 |
| 512 B, warm | 644.53 → 449.22 | 644.53 → 449.22 | 644.53 → 449.22 | 644.53 → 449.22 |
| 4 KiB, warm | 4,531.25 → 3,125 | 4,687.50 → 3,125 | 4,687.50 → 3,125 | 4,687.50 → 3,125 |
| 16 KiB, warm | 18,125 → 12,187.50 | 18,125 → 12,187.50 | 18,750 → 12,500 | 18,750 → 12,187.50 |

We reused the four isolated baseline sessions from the key-reuse study
after verifying the native image, benchmark code, emulator and saved
sessions. In a separate drift check the TX ran the unrelated SHA-256
control slower, so the entire exploratory series is listed separately.
Each new candidate session passed both preset control checks on its first
attempt. The SHA-256 and ChaCha20 medians had to fall within 5% of their
baseline references. [Samples](offline-samples.csv) · [Run and pooled medians](offline-comparison.csv) · [All control timings](offline-controls.csv) · [Hashes and method](offline-metadata.json)

## ARM instructions per record

Unicorn gave identical counts on both CPU models. These are warm-key
encryption results with separate aligned buffers, a 96-bit nonce, 13 bytes
of AAD and a full tag. The counts cover native execution and exclude the
68K bridge and the Palm trap.

| Payload | AES-128 before → after | Reduction | AES-256 before → after | Reduction |
| --- | ---: | ---: | ---: | ---: |
| 16 B | 5,141 → 3,875 | 24.6% | 5,933 → 4,531 | 23.6% |
| 512 B | 60,073 → 40,862 | 32.0% | 73,141 → 51,686 | 29.3% |
| 4 KiB | 457,001 → 307,618 | 32.7% | 558,773 → 391,914 | 29.9% |
| 16 KiB | 1,817,897 → 1,222,126 | 32.8% | 2,223,797 → 1,558,326 | 29.9% |

Across all 384 combinations of CPU, key size, direction, length, request
offset and buffer layout, warm calls took 22.7–32.8% fewer instructions.
The first record under a new key took 16.3–32.7% fewer instructions.
[Full instruction counts](instructions.csv)

## Implementation and tradeoffs

The ARM round loop alternates between two sets of registers. Each column
uses four byte S-box loads and fixed shifts and XORs for MixColumns. In a
whole record longer than 32 bytes, only the last byte of the counter
changes between carries. After ShiftRows it contributes to column zero in
the first round, then to one byte in each column of the second round.
PalmTLS computes the fixed contributions once and combines them with
those five varying S-box results for each block. At the first carry,
after 4,064 payload bytes, it recomputes the fixed contributions. Further
carries arrive every 4,096 bytes. The existing counter storage holds the
four partial columns after tag-mask generation and is cleared at the end
of the record. [AES transformations](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf) · [GCM counter construction](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

GHASH reads each pair of four-word table rows with ARM multiple-register
loads. It collects four discarded bytes and applies the reflected polynomial
reduction once per word. The affected high bits cannot reach the outgoing
low byte within those four steps. Both the AES S-box and the GHASH tables
still use secret-dependent indices.

The ARM image grew from 60,244 to 61,308 bytes (+1,064). The full ARM PRC
grew from 710,003 to 711,067 bytes. The 756-byte key context and 64-byte
per-record workspace fit the existing allocations. Peak stack reservation
was 592 bytes in all 288 stack comparisons. The deepest memory access
moved from 264 to 288 bytes. [Stack measurements](stack.csv)

## Verification and reproduction

The host, TI925T, PXA255 and PXA270 passed 340 streaming, 814 whole-record
and 201 cached AES-GCM cases each. The OpenSSL comparisons exercise the
32/33-byte threshold, both sides of the first two counter carries,
unaligned and overlapping buffers, tag rejection and the 64 KiB limit.
The host AES suite also passed under undefined-behavior instrumentation.
All four ARM library profiles and the offline benchmark contain the same
native image. [Oracle tests](../../../tests/crypto_oracle_test.py)

Build each revision and save its `armc0001.bin`, full ARM PRC and matching
benchmark PRC before switching builds. The counter script uses the
project's Unicorn environment and the same checked vectors as the
key-reuse benchmark.

```sh
make check
make -C library test-arm
make -C library test-prc benchmark-palm
bench=library/bench/baselines/2026-12-08-arm-aes-bulk
python3 "$bench/count-records.py" baseline.bin candidate.bin
python3 "$bench/count-records.py" --stack baseline.bin candidate.bin
```

For the offline comparison, run each matched pair twice per board from
the same saved session with `--mips 100`. For live throughput, use the
256 KiB fixture on the release client and local server. Select
`palmTlsProtocolTls12` and `HANDSHAKE_TLS12_PORT` for its TLS 1.2 run.
[Palm benchmark instructions](../../README.md) · [Bandwidth fixture](../2026-12-03-arm-aes-record/tls-bandwidth-fixture.patch)
