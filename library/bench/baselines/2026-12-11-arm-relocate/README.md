# ARM engine relocation and session dispatch

Compared with `757f739`, moving relocation to the ARMlet cut mean cold
TLS 1.3 open time by **5.55% on the Tungsten E2 and 5.21% on the
Palm TX**. Both measures use cp-uarm at 100 MIPS. Physical devices may
give different timings.

## TLS 1.3 opens

The [client](../../release.c) times the interval from a connected TCP
socket to a usable TLS connection. It excludes application data and
close. Each cell shows guest milliseconds averaged over 60 opens per
build, with P-256 ECDHE, eight trust anchors and `TLS_AES_256_GCM_SHA384`.
Percentages use unrounded means. The guest clock advances in 10 ms ticks.

| Phase or open | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Engine load within cold open | 31.83 → 22.67 (−28.80%) | 35.50 → 26.50 (−25.35%) |
| Cold full | 168.17 → 158.83 (−5.55%) | 172.67 → 163.67 (−5.21%) |
| Warm full | 75.33 → 74.00 (−1.77%) | 74.17 → 72.00 (−2.92%) |
| Resumed | 49.00 → 48.00 (−2.04%) | 48.67 → 47.50 (−2.40%) |

Cold medians fell from 170 to 160 ms on both boards. All eight
combinations of board and chain improved, with mean savings of
7.33–12.67 ms. Engine loading accounted for almost all the gain.
Mean time inside the cold handshake itself rose by 0.17 ms on E2 and
1.33 ms on TX.

Pooled warm and resumed medians held at 70 and 50 ms on each board.
Two resumption means rose by 1.33 ms, with the P-256 chain on E2 and
the RSA-4096 issuer on TX. The small differences in warm and resumed
means are below one clock tick.

The four issuer and server combinations were RSA-2048 with P-256,
RSA-4096 with P-256, two RSA-2048 keys and two P-256 keys. Each board
and build used three sessions per combination. Each session ran five
cold, warm and resumed triples. The 360 baseline opens from the
[transcript study](../2026-12-11-arm-transcript) were verified again
against the guest databases and server logs. The candidate used the
same client code, rebound to the new native image. The server confirmed
360 ECDSA signatures, 120 RSA-PSS signatures and 240 resumptions.

Baseline and candidate ran in separate batches on a shared host.
Ten candidate sessions started while unrelated emulators were running.
We repeated all ten and used the repeats in the table. No other emulator
was detected at launch for the 48 sessions in the main comparison.
This check does not exclude host activity during a run. Using the
[150 original observations](first-batch.csv) in place of the repeats
gave the same pooled cold means on both boards.

[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Checks](handshake-metadata.json)

### Startup profile and compatibility

A separate run with the RSA-2048 issuer, P-256 server and
`TLS_AES_128_GCM_SHA256` measured the loader phases. Each value below
averages ten cold opens per board and build. The relocation phase
includes preparing the scratch copy and writing the completed banks.

| Cold phase, ms | E2 | TX |
| --- | ---: | ---: |
| Relocation | 11 → 2 | 14 → 2 |
| Total engine load | 31 → 21 | 32 → 25 |

Warm and resumed profiles recorded no loader calls. Both builds passed
the six accompanying regression checks on both boards, including
cancellation, cooperative slot isolation, hostname and CA handling,
and TLS 1.2 full and resumed connections. Each board also completed
ten full and five resumed connections with the candidate Browser package.

[Profile samples](mixed-profile.csv) · [Profile checks](mixed-checks.json) ·
[Browser checks](smoke-checks.json)

## Reading a reply one byte at a time

The one-byte read test uses the Full ARM library, RSA-2048 issuer and
server, P-256 key agreement and `TLS_AES_256_GCM_SHA384`. Each server
response is 2,048 bytes. After the request write, the timer covers
delivery, decryption, cooperative retries, 2,048 successful one-byte
reads and validation of every byte. The handshake and close fall
outside this timer. Each build ran 15 connections per board from
one saved session, with opposite build order on the two boards.

| Board | Mean read time, ms | Median read time, ms | Mean reduction |
| --- | ---: | ---: | ---: |
| E2 (PXA255) | 1,696.00 → 221.33 | 1,700 → 220 | 86.95% |
| TX (PXA270) | 1,695.33 → 220.67 | 1,700 → 220 | 86.98% |

This intentionally stresses the cost of repeated API calls. Larger
buffers amortize that cost over many bytes. The percentages here apply
only to this read pattern.

[Samples](small-read.csv) · [Run checks](small-read-checks.json) ·
[Reproduction](small-read.md)

## What changed

The OS 5 resident loader sends the offsets for each target bank to
the native ARMlet in one call. Full TLS 1.3 uses 25 groups and one
known-answer call before touching the engine. The resident session
dispatcher now uses OS memory traps for the result and parameter blocks.
When the requested protocol matches the loaded engine it also avoids
reopening the database to check the same resources.

All four ARM packages grew by **1,062 bytes** each. The resident
`libr:0` grew from 9,884 to 10,370 bytes and `armc:1` from 52,956 to
53,532. All engine and relocation resources stayed byte-identical, as
did every resource in the three standalone 68K packages.

### Packaged code checks

The probes execute the packaged resident code in Unicorn, model Palm OS
traps and stop at the engine boundary. The loader probe also executes
the actual ARMlet. Counts exclude OS and PACE internals and work inside
the TLS engine. The two instruction sets have different costs.

| Full ARM operation | Emulated 68K instructions | ARM instructions | OS traps | Resident stack, bytes |
| --- | ---: | ---: | ---: | ---: |
| Cold TLS 1.3 open | 61,242 → 2,773 | 0 → 92,674 | 107 → 140 | 540 → 690 |
| Warm TLS 1.3 open | 4,189 → 257 | 0 | 25 → 7 | 540 → 440 |
| Handshake step | 3,774 → 148 | 0 | 3 → 5 | 538 → 438 |
| Read | 3,790 → 164 | 0 | 3 → 5 | 544 → 444 |
| Write | 3,789 → 163 | 0 | 3 → 5 | 544 → 444 |

The table uses session slot zero. Cold TLS 1.3 needs 150 more resident
stack bytes and 160 bytes of native stack during relocation. Peak bank
scratch stayed at 63,671 bytes with four storage writes. The injected
mid-load failure reached 972 bytes of resident stack during cleanup.
These figures cover only the measured code.

The [dispatch probe](count-dispatch.py) checked 431 cases per build
across seven packages, including both slots, busy states, protocol
switches and invalid parameters. The [loader probe](count-loader.py)
verified all relocated bytes against addresses calculated from the
linked pointers on the PXA255, PXA270, TI925T and standalone 68K paths.
It exercised an unsupported CPU, a prior ARM self-test failure, a
failed native resource lock, an incorrect known answer and fallback
to database storage. An injected failure after modifying the second
bank stopped the load with status 4, released all allocations and
locks, and never entered the engine.

[Dispatch counts](dispatch.csv) · [Loader counts and bank hashes](loader.csv)

## Reproduction

Build `757f739` and the candidate using `make bootstrap`, `make check`
and `make -C library profiles`. Save the seven `PalmTLS*.prc` files in
`library/build/palm` for each build. Set `old` and `new` to the two
directories and use the project's Unicorn environment.

```sh
make -C library test-arm
study=library/bench/baselines/2026-12-11-arm-relocate
python3 -B "$study/count-dispatch.py" "$old" "$new" > dispatch.csv
python3 -B "$study/count-loader.py" "$old" "$new" \
  --model pxa255 --model pxa270 --model ti925t > loader.csv
```

[Package hashes and changed resources](package-checks.json)

The probes depend on the Palm structure layout in these two builds.
The [relocation oracle](../../../tests/crypto_oracle_test.py) checks
unaligned inputs, bounds, arithmetic carry and wrap, invalid groups,
and guards around the buffers. The [loader tests](../../../tests/loader_relocation_test.py)
also exercise legacy tables and allocation and write failures.

Use the [four-fixture procedure](../2026-12-10-arm-import/README.md#reproduction)
with `('mixed4096', 3, '0403')` for three sessions per fixture and
board. Bind each client to its library with [bind-release-image.py](../../bind-release-image.py).
Use the RSA-2048/P-256 fixture with AES-128-GCM for the
[profile and regressions](../../README.md#full-and-resumed-tls-13-handshakes).
Keep test keys, Palm backups and session images private.
