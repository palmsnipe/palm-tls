# PalmTLS 0.1.16 to 0.1.17 on ARM

We compared the [published 0.1.16 Full ARM library](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.16)
with the [0.1.17 benchmark build](https://github.com/palmsnipe/palm-tls/actions/runs/49365490916)
from [73d3034](https://github.com/palmsnipe/palm-tls/commit/73d30343285897153ddce2f90a6aefd9ff49d92a).
Both builds used the same toolchain image and wolfSSL revision.
The Full ARM PRC grew by 6,800 bytes to 718,929 bytes. Its native
ARM resource grew from 54,436 to 59,340 bytes.

## TLS 1.3 session opens

| Issuer | TLS 1.3 open | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | --- | ---: | ---: |
| P-256 | Cold full | 136.0 → 122.7 (9.80%) | 142.7 → 132.7 (7.01%) |
| P-256 | Warm full | 68.0 → 64.0 (5.88%) | 64.7 → 65.3 (−1.03%) |
| P-256 | Resumed | 43.3 → 41.3 (4.62%) | 43.3 → 46.7 (−7.69%) |
| RSA-2048 | Cold full | 142.7 → 127.3 (10.75%) | 148.0 → 132.7 (10.36%) |
| RSA-2048 | Warm full | 68.7 → 64.7 (5.83%) | 66.0 → 63.3 (4.04%) |
| RSA-2048 | Resumed | 43.3 → 41.3 (4.62%) | 43.3 → 43.3 (0.00%) |

Each cell compares the mean elapsed time in milliseconds across 15 opens
per version. Percentages give time saved using unrounded means.
A negative percentage means the open took longer. The Palm clock advances
in 10 ms ticks. Small differences can reflect timer resolution and
variation between launches. [Comparison data](comparison.csv) also gives
the median, 90th percentile and a pooled result with both issuers weighted
equally. The release pipeline runs a separate ChaCha20-Poly1305 comparison
with the final candidate and reports medians.

Cold means fell in all 12 launch pairs, by 8 to 18 ms per pair.
The first eight pairs had no other emulator running at either launch.
The last four pairs started alongside other emulator processes.
With only the [first eight pairs](quiet-pairs.csv), cold means fell
10.75% on the E2 and 9.03% on the TX, close to the 10.29% and 8.72%
reductions across all pairs. The TX resumed mean rose by 1.5 ms in
those eight pairs and by 1.7 ms overall.

## Test conditions

CloudpilotEmu ran the Tungsten E2 and Palm TX at 100 MIPS against a
local OpenSSL server. Each board and issuer combination had three
matched pairs of fresh emulator launches. The runner alternated which
version ran first. Each launch ran five sequences of three opens.

- **Cold full** starts after a cache purge and includes engine loading.
- **Warm full** keeps the engine loaded and disables session resumption.
- **Resumed** uses a TLS 1.3 ticket.

The unprofiled client timed session open through handshake completion.
DNS, TCP setup, application data and close were outside the timer.
Both fixtures used eight trust anchors, P-256 key exchange, a P-256
server key and `TLS_AES_256_GCM_SHA384`. The `p256` fixture used an
ECDSA issuer and `mixed` used an RSA-2048 issuer. The server confirmed
one ClientHello per open, ECDSA with P-256 and SHA-256 for the live
signatures on all 240 full connections, and resumption on the other 120.
These emulator runs do not establish timings on physical hardware.

## Data and reproduction

In [samples.csv](samples.csv), `e2` is the PXA255 and `tx` is the
PXA270. `baseline` means 0.1.16 and `candidate` means 0.1.17.
Multiply `open_ticks` by 10 to recover elapsed milliseconds.
`run` identifies the launch pair within a board and fixture.
`position` gives the order within the pair.
The `other_emulators` column counts other cp-uarm processes at launch.

[Provenance](provenance.json) records the CI inputs, benchmark clients,
board image hashes, certificate fingerprints and hashes of the guest
results and server logs. The normalized PRC hashes zero the Palm database
timestamps at offsets 36 through 43 so builds can be compared across dates.

From the repository root, set `BASELINE` and `CANDIDATE` to the Full ARM
PRCs, `CP_UARM` to the emulator and the two session variables to initialized
board images. Use a Python build with TLS 1.3 support, the Palm toolchain
and OpenSSL.

```sh
work=$(mktemp -d)
python3 -B library/bench/baselines/2026-12-14-arm-trust/paired.py \
    --baseline "$BASELINE" --candidate "$CANDIDATE" \
    --emulator "$CP_UARM" --e2 "$E2_SESSION" --tx "$TX_SESSION" \
    --repeats 3 --anchors 8 --port 22443 --output "$work/paired"
```

The runner generates a fresh certificate chain for each issuer and keeps
it fixed across builds. Repeat the command with `--check` and the same
inputs to revalidate the saved runs and regenerate the CSVs. Keep the
working directory private because it contains keys and session copies.
