# PalmTLS 0.1.15 to 0.1.16 on ARM

We compared the published [0.1.15 Full ARM library](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.15)
with the [0.1.16 benchmark build](https://github.com/palmsnipe/palm-tls/actions/runs/48931517465)
at [b44b45a](https://github.com/palmsnipe/palm-tls/commit/b44b45a526a8b6f8da91e4748bfe13b39ba8f9b5).
CloudpilotEmu ran each Palm OS 5 board at 100 MIPS against a local
OpenSSL server. Each cell gives the two median session-open times in
milliseconds and the percentage of time saved.

| Certificate issuer | TLS 1.3 open | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | --- | ---: | ---: |
| P-256 | Cold full | 200 → 140 (30.0%) | 200 → 140 (30.0%) |
| P-256 | Warm full | 100 → 70 (30.0%) | 100 → 60 (40.0%) |
| P-256 | Resumed | 70 → 40 (42.9%) | 70 → 40 (42.9%) |
| RSA-2048 | Cold full | 210 → 140 (33.3%) | 210 → 140 (33.3%) |
| RSA-2048 | Warm full | 120 → 70 (41.7%) | 120 → 60 (50.0%) |
| RSA-2048 | Resumed | 70 → 40 (42.9%) | 70 → 40 (42.9%) |

Each median covers 15 opens across three fresh emulator sessions. Each
session ran five sets of cold, warm and resumed opens, in that order.
The unprofiled client timed session open through handshake completion
on a 100 Hz guest clock. Cold opens included engine loading after a cache
purge. Warm full opens kept the engine loaded and disabled resumption.
TCP setup, application I/O and close were outside the timer. The two builds
ran in separate batches. Real devices and remote servers may differ.

Both fixtures used eight trust anchors, P-256 server keys, P-256 ECDHE
and `TLS_AES_256_GCM_SHA384`. One issuer signed the server certificate
with ECDSA. The other used RSA PKCS#1 v1.5 with exponent 65537.
Both used SHA-256. The RSA issuer affects certificate verification on
full opens. Resumption skips the certificate exchange.

For each fixture both builds used the same certificate, trust store and
benchmark client code. All 360 opens passed CA and hostname checks and
exchanged encrypted application data. OpenSSL confirmed one ClientHello
per open, 240 full handshakes with ECDSA CertificateVerify and 120
resumptions. The client verified the server reply and completed TLS close.

[Samples in ticks](samples.csv) · [Ranges](summary.csv) ·
[Time saved](comparison.csv) · [Build, fixture and run hashes](provenance.json)

## Reading the data

In the CSV files, `p256` means a P-256 issuer and `mixed` means an
RSA-2048 issuer. `e2` and `tx` identify the two boards. The builds
`baseline` and `candidate` correspond to 0.1.15 and 0.1.16. Each `run`
is one emulator session (1–3), with five sets numbered 0–4 in `sample`.

Use `open_ticks` for the full elapsed time. `load_ticks` measures engine
loading and `reported_handshake_ticks` is the library’s own handshake
timer. Each tick is 10 ms. Read shifts of a single tick alongside the
sample distributions and mean times in the linked CSVs.

The client’s `session_reused` and OpenSSL’s `server_resumed` are 1 for a
resumed session and 0 for a full handshake. `client_hellos` counts client
hellos. The server reported `certificate_verify_scheme` as `0x0403`
(ECDSA with P-256 and SHA-256) for full opens. Resumed rows leave it empty.
A negative saving means that the median rose. Percentages use unrounded values.

## Reproduction

From the project root, set `STUDY` to this directory. Set `BASELINE` and
`CANDIDATE` to the Full ARM PRCs, `CP_UARM` to the emulator, and
`E2_SESSION` and `TX_SESSION` to initialized board images. Use the Palm
toolchain, OpenSSL and a Python build with TLS 1.3 support.

```sh
work=$(mktemp -d)
source_dir=library/bench/baselines/2026-12-10-arm-rsa
patch -s -o "$work/run.py" "$source_dir/reproduce-rsa.py" "$STUDY/reproduce.patch"
python3 "$work/run.py" --baseline "$BASELINE" --candidate "$CANDIDATE" \
    --emulator "$CP_UARM" --e2 "$E2_SESSION" --tx "$TX_SESSION" \
    --output "$work/results"
```

The runner creates new local certificates, keeps each fixture fixed across
builds and checks the guest results against each server log. Keep the
working directory private. It contains keys and copies of the board images.
Pool individual `open_ticks` by build, board, fixture and case and multiply
by 10 for milliseconds. The provenance file includes the measured PRC hashes
and hashes with Palm database timestamps at bytes 36–43 zeroed for comparison
across builds.
