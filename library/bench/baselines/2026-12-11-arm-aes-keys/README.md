# ARM TLS 1.3 AES-GCM key setup

The dedicated ARM TLS 1.3 engine used to expand a key in wolfSSL and
repeat the work in the ARMlet on the first record. Command 24 now
builds the ARM cache and exports the software AES schedule and GHASH
subkey in one pass. The software fallback remains available.

## Key setup and the first 16-byte record

Across both emulated boards, preparing the key on ARM reduced the mean
time for this operation by **70.81–74.55%**. Every one of the 32 paired
batches was faster with native preparation. This measures frequent
rekeying. A long stream with an established key sees little change.

| Board | AES key size | Original path, ms | Prepared on ARM, ms | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Tungsten E2 (PXA255) | 128 | 0.925 | 0.270 | 70.81% |
| Tungsten E2 (PXA255) | 256 | 1.100 | 0.280 | 74.55% |
| Palm TX (PXA270) | 128 | 0.945 | 0.270 | 71.43% |
| Palm TX (PXA270) | 256 | 1.095 | 0.280 | 74.43% |

Each mean covers 2,000 operations in eight batches of 250. We toggled
the new preparation step in the same instrumented TLS 1.3 engine and
alternated which path ran first. Both paths timed setting the key,
encrypting the first record, checking the cache state and comparing
the ciphertext and tag with the expected values. All 16,000 operations
passed. One tick changes a batch mean by 0.04 ms.

The native image matched the Full package byte for byte. We also
compared eight linked AES functions against the Full package. All
matched after normalizing the 55 relocation sites and checking their
targets. Other emulators were active during both offline runs. These
are cp-uarm results at 100 MIPS. Physical device timings may differ.

[Paired samples](paired-samples.csv) · [Checks](paired-checks.json) ·
[Procedure and benchmark patch](paired.md)

## TLS 1.3 connections

We compared the Full ARM package with `61f2c10` on cp-uarm at 100 MIPS.
The [client](../../release.c) times each open from an established TCP
connection to usable TLS, excluding application I/O and close. Each
value below is a mean in guest milliseconds over 60 opens per build,
using P-256 ECDHE, eight trust anchors and `TLS_AES_256_GCM_SHA384`.
Percent changes use unrounded means. Cold opens include engine loading.

| Phase or open | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Engine load within cold open | 22.67 → 22.17 (−2.21%) | 26.50 → 27.33 (+3.14%) |
| Cold full | 158.83 → 155.00 (−2.41%) | 163.67 → 162.00 (−1.02%) |
| Warm full | 74.00 → 70.33 (−4.95%) | 72.00 → 68.67 (−4.63%) |
| Resumed | 48.00 → 44.33 (−7.64%) | 47.50 → 45.67 (−3.86%) |

The mean warm time fell for all eight board and certificate
combinations, by 2.00–4.67 ms. Seven cold means fell and one held.
Seven resumption means fell. On TX with an RSA-4096 issuer and P-256
server, the mean resumption time rose by 1.33 ms. On E2, cold and
resumed medians fell by one tick to 150 and 40 ms respectively.
The warm median stayed at 70 ms. TX medians stayed at 160, 70 and
50 ms for cold, warm and resumed opens.

Each board used three sessions for each issuer and server pair,
with five cold, warm and resumed triples per session. The four pairs
were RSA-2048 with P-256, RSA-4096 with P-256, two RSA-2048 keys and
two P-256 keys. We verified the 360 baseline observations against the
[relocation study](../2026-12-11-arm-relocate). The client used each
build's matching native image. Across the two builds, server logs
confirmed 360 ECDSA signatures, 120 RSA-PSS signatures and 240 resumptions.

[Individual opens](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Run metadata](handshake-metadata.json)

### Shared host and repeatability

The first two rounds used a package built before the offline self-test
alignment correction described below. Both had the same native code
and the same AES setup and record functions as the final build.
The first round overlapped a dependency rebuild. We repeated the whole
matrix after confirming that the rebuilt package resources were
identical. Other emulators were observed in 22 of 24 sessions in the
first round and 24 of 24 in the second.

| Earlier candidate batches, mean ms | Cold full | Warm full | Resumed |
| --- | ---: | ---: | ---: |
| E2, first | 168.17 | 75.00 | 47.17 |
| E2, second | 155.33 | 70.00 | 45.00 |
| TX, first | 182.17 | 76.33 | 48.67 |
| TX, second | 165.67 | 70.83 | 45.50 |

We ran all 24 candidate sessions again with the corrected release
profiles. The main comparison above uses this final package. The
earlier rounds are archived separately. Other emulators ran at 21 of 24
final launches and at none of the baseline launches. During the runs
we also sampled process counts for the candidate, observing overlap
in 23 of 24 sessions. The clock advances in 10 ms ticks. All changes
in the mean open times are smaller than one tick, and the earlier
cold times varied by more than the observed savings. Treat these
connection results as estimates.

[First batch samples](first-batch.csv) · [First batch metadata](first-batch.json) ·
[Second batch samples](second-batch.csv) · [Second batch metadata](second-batch.json)

### Other suites and regression checks

One additional session per board, build and suite used the RSA-2048
issuer and P-256 server. Each cell shows the mean of five opens in ms.
The variation in the ChaCha20 control illustrates the uncertainty in
small comparisons.

| Board and SHA-256 suite | Cold full | Warm full | Resumed |
| --- | ---: | ---: | ---: |
| E2 AES-128-GCM | 146 → 142 | 64 → 64 | 40 → 30 |
| TX AES-128-GCM | 156 → 150 | 60 → 60 | 40 → 38 |
| E2 ChaCha20-Poly1305 | 146 → 144 | 60 → 60 | 36 → 36 |
| TX ChaCha20-Poly1305 | 150 → 150 | 60 → 58 | 34 → 36 |

[SHA-256 opens](sha256-opens.csv) · [Run checks](sha256-checks.json)

The [profiled AES-128 runs](mixed-profile.csv) add 120 opens with
context caching enabled and disabled. Both boards passed the
[regression checks](mixed-checks.json) for trust ownership, hostname
handling and bad CAs, purge, cancellation, slot isolation and full and
resumed TLS 1.2. The [Browser smoke test](smoke-checks.json) passed
ten full RSA-PSS and five resumed TLS 1.3 opens per board.

The Full and Browser libraries also passed their offline TLS 1.2
and 1.3 self-tests on both boards. The [Palm bench app](../../palm.c)
ran five profiled calls and one legacy call per package and board.
We shortened the unrelated raw benchmark target to four ticks for
this check. The self-tests themselves ran unchanged.

## Key setup and record instructions

We ran the [linked probe](count-gcm.py) on PXA255 and PXA270 Unicorn
models. It executes the TLS 1.3 engine's 68K instructions, models the
Palm OS traps and runs the packaged native image. Both models gave the
same counts. Palm OS trap internals and the cost of emulating each 68K
instruction are outside these counts. The two instruction sets therefore
need separate columns.

| Seal operation | 68K instructions | Native instructions | Native calls |
| --- | ---: | ---: | ---: |
| AES-128 setup | 3,634 → 254 | 0 → 3,368 | 0 → 1 |
| AES-256 setup | 4,443 → 260 | 0 → 3,978 | 0 → 1 |
| AES-128 setup plus first 37-byte record | 3,946 → 551 | 9,017 → 9,952 | 1 → 2 |
| AES-256 setup plus first 37-byte record | 4,755 → 557 | 10,940 → 11,874 | 1 → 2 |
| AES-128 cached 1,024-byte record | 295 → 297 | 79,044 → 79,049 | 1 → 1 |
| AES-256 cached 1,024-byte record | 295 → 297 | 100,364 → 100,369 | 1 → 1 |

Setup costs 93.01% fewer emulated instructions for AES-128 and 94.15%
fewer for AES-256. The native work now includes exporting the software
schedule. Subsequent cached records still use one native call. Sealing
costs two more guest instructions and five more native instructions,
and opening costs two more guest and six more native instructions.

The probe checked 64 operations and 100 controls across both CPU
models. It compared the 336-byte wolfSSL `Aes` state with software
setup and checked ciphertext, plaintext and tags against Node/OpenSSL.
Controls include a rejected startup check, a failed preparation call,
cache allocation failure, rekeying, AES-192, nonstandard IV length,
tampered tags, disabling ARM after key installation, and cleanup.

[Instruction counts](gcm-instructions.csv) · [Inputs and package checks](gcm-checks.json)

## Scope and tests

The Full and Modern ARM packages grew by 1,300 bytes each. TLS13 grew
by 1,288 bytes and Browser by 348 bytes. The shared native image accounts
for 352 bytes. The resident dispatcher, TLS 1.1 resources and all
standalone 68K package resources stayed byte-identical.

The offline timing app exposed an existing mismatch in the ARM
self-test. Its stack-local wolfSSL `Aes` occupied 312 bytes, while
the linked archive used 336. The TLS 1.2, TLS 1.3 and Browser engine
objects now use the archive's ARM build flag, including its alignment
setting. Browser keeps the 16-byte reference tag with the other AES-GCM
test data in the fifth segment. Its fourth segment uses 64,992 of
65,000 bytes. Only the dedicated TLS 1.3 engine uses command 24.

The dedicated ARM TLS 1.3 engine requests the 759-byte cache allocation
when installing a key. This moves the allocation earlier, including for
a key replaced before its first record. The four-slot limit remains
unchanged. An allocation failure leaves the original software setup
and first-record retry available. Command 24 returns both representations
in the existing shared request. The bridge clears that request on success
and failure. Each cached key is cleared on replacement or release.

The [native oracle](../../../tests/crypto_oracle_test.py) checks AES key
schedules and H, request offsets 0–3, invalid lengths and reserved bytes,
and use of the resulting cache for seal and open. The [bridge tests](../../../tests/aes_gcm_cache_bridge_test.py)
cover slot pressure, memory guards, cache ownership and erasure. They
also passed with AddressSanitizer and UndefinedBehaviorSanitizer.

## Reproduction

Build `61f2c10` and the candidate with `make bootstrap`, `make check`
and `make -C library profiles`. For each build save
`library/build/palm/PalmTLSArm.prc`, `armc0001.bin` and
`arm/library-tls13.elf` together. Set `old` and `new` to those
directories. Run the probe from the candidate checkout with the
project's Unicorn environment and the Palm toolchain on the path.

```sh
make -C library test-arm
study=library/bench/baselines/2026-12-11-arm-aes-keys
python3 -B "$study/count-gcm.py" "$old" "$new" \
  "$(command -v m68k-none-elf-nm)" > gcm-instructions.csv
```

Use the [paired procedure](paired.md) for the offline measurements.
Use the [four-fixture procedure](../2026-12-10-arm-import/README.md#reproduction)
with `('mixed4096', 3, '0403')` for the AES-256 runs. Bind each client
to its library with [bind-release-image.py](../../bind-release-image.py).
For the SHA-256 controls use the RSA-2048 issuer and P-256 server and
select each suite with OpenSSL's Ciphersuites setting. Use AES-128-GCM
with the same fixture for the [profiles and regressions](../../README.md#full-and-resumed-tls-13-handshakes).
Keep keys, Palm backups and session images private.
