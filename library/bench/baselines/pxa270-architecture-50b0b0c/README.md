# PXA270 architecture changes after 50b0b0c

Each round compares the Full ARM PRC against its immediate predecessor
in the Palm TX emulator at 100 MIPS. Two matched pairs per issuer
alternate launch order. Each of the eight launches measures five
sequences of cold full, warm full and resumed TLS 1.3 opens. Each mean
therefore covers 20 opens per build. Both fixtures have eight roots,
a P-256 leaf, P-256 key exchange and AES-256-GCM with SHA-384. One
issuer uses P-256 and the other RSA-2048.

Timing starts after TCP setup and ends at handshake completion. A cold
open includes loading after purge. A warm full open keeps the engine
loaded with resumption disabled. The local OpenSSL server independently
checks session reuse. Guest ticks are 10 ms, so small differences are
inconclusive. Fixtures are regenerated per round. Compare within each
pair of builds and avoid adding percentages across rounds.

To reproduce with the Palm toolchain from the repository root, build
each revision with `make -C library profiles`, save its
`library/build/palm/PalmTLSArm.prc` and set `old` and `new` to the
two absolute paths. Set the emulator and private session paths, use
a new private output directory and set `n` to the round number.
Only the TX session runs. Append `--check` to revalidate saved runs.

```sh
python3.12 -B library/bench/baselines/2026-12-14-arm-trust/paired.py \
    --baseline "$old" --candidate "$new" --emulator "$CP_UARM" \
    --e2 "$E2_SESSION" --tx "$TX_SESSION" --board tx --repeats 2 \
    --anchors 8 --port "26${n}43" --output "$work/b$n"
```

## 1. Reuse positive protocol discovery results

An OS 5 library instance remembers the protocols found in its installed
PRC across engine purges and switches. A miss retries discovery. A
capabilities query refreshes the bits and the last close releases them.
Random readiness stays dynamic. The loader still checks resources.
The resident test exercises cold starts, switching and lookup failure.
[Mean cold, warm and resumed opens](round-1/comparison.csv) went from
128 to 127.5 ms, 61.5 to 61.5 ms and 41.5 to 41.5 ms.
