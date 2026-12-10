# ARM TLS 1.3 key derivation with SHA-384

The standard ARM TLS 1.3 engine now computes short HKDF extracts and
single-block expansions in one HMAC-SHA384 call. Previously wolfSSL on
the 68K side prepared both HMAC pads and passed the four SHA-384 blocks
to the ARMlet individually. The ARMlet now prepares the pads and computes
the full HMAC. The bridge copies the requested prefix into the output.

## TLS 1.3 with AES-256-GCM

The Tungsten E2 (PXA255) and Palm TX (PXA270) produced the same medians.
Each row compares the published [v0.1.14 Full ARM library](https://github.com/palmsnipe/palm-tls/releases/tag/v0.1.14)
with the optimized Full ARM library. A local build of v0.1.14 with the
candidate toolchain reproduced all six published medians.

| Session open | v0.1.14 median | New median | Time saved | E2 mean (ms) | TX mean (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold full | 260 ms | 240 ms | 7.7% | 261.3 → 242.0 | 265.3 → 244.0 |
| Warm full | 150 ms | 130 ms | 13.3% | 154.7 → 132.7 | 154.7 → 134.0 |
| Resumed | 130 ms | 100 ms | 23.1% | 128.0 → 98.7 | 128.7 → 99.3 |

Each board and build ran three fresh CloudpilotEmu sessions at 100 MIPS.
Each session repeated five sets of cold, warm and resumed connections,
giving 15 observations per case. The Palm clock ticks every 10 ms. The
unprofiled client timed the session open and handshake after TCP connected.
Cold opens included engine loading and trust setup after a cache purge.
The encrypted request and reply ran outside the timer.

All 270 connections used the same certificate, eight trust anchors,
P-256 and `TLS_AES_256_GCM_SHA384`. OpenSSL confirmed one ClientHello,
the expected resumption state and the application request on every
connection. The client verified the server identity and checked the reply.
These timings measure emulated devices against a local server.
[Samples](handshake-samples.csv) · [Ranges](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Build and fixture hashes](handshake-metadata.json)

## SHA-256 control

Each board ran five samples per case with the published and optimized
libraries using `TLS_CHACHA20_POLY1305_SHA256`. All 60 connections
passed. The E2 cold median moved from 230 to 220 ms, one clock tick.
All other medians matched and the means differed by at most 2 ms.
[Control samples](control-samples.csv) · [Ranges](control-summary.csv) ·
[Comparisons](control-comparison.csv) · [Control hashes](control-metadata.json)

## Native cost and limits

For a 48-byte key and 48-byte message the two CPU models counted
46,084 native instructions across four SHA-384 transforms in v0.1.14.
The new HMAC call took 44,642 instructions aligned and 45,055 at offsets
1–3. Across the 64 HMAC-SHA384 comparisons, native instruction counts fell
by 0.8–3.2%. These counts exclude the 68K HMAC code, request packing and
Palm traps. The handshake measurements include those costs.

The HMAC-SHA384 peak native stack reservation grew from 560 to 936 bytes.
Keeping the two HMAC workspaces out of the dispatcher reduced the first
prototype's peak by 168 bytes. Compared with the local v0.1.14 build, the
native image grew from 56,180 to 56,980 bytes and the Full ARM PRC grew
from 705,939 to 707,147 bytes.
[Instruction counts](instructions.csv) · [Stack use](stack.csv)

Keys up to 128 bytes and messages up to 111 bytes fit in two inner hash
blocks. An expansion reserves one message byte for the counter and returns
at most 48 bytes. Larger requests use the existing wolfSSL path. The
host and both XScale models each matched Python's HMAC on all 57,792
combinations of key length, message length and request offset. The
[bridge tests](../../../tests/hkdf_bridge_test.py) cover disabled acceleration,
aliased output, truncation, failed calls and request erasure.

## Reproduction

Build with `make check` and run `make -C library test-arm` in the project's
Unicorn environment. Extract `armc:1` from the published Full ARM PRC as
`baseline.bin` and save the candidate's `library/build/palm/armc0001.bin`
as `candidate.bin`. Run the native probes from the repository root.

```sh
probe=library/bench/baselines/2026-12-10-arm-hkdf-sha384/count-hmac384.py
python3 "$probe" baseline.bin candidate.bin
python3 "$probe" baseline.bin candidate.bin --stack
```

For the [Palm session comparison](../../README.md#comparing-published-versions),
use the unprofiled release client, eight anchors, `--group p256` and port
19443. Set the server's OpenSSL `Ciphersuites` to the single suite under
test. Reuse the fixture across builds and bind the same client to each
library. Start each run from the same saved board session with `--mips 100`.
Pool individual `open_ticks` by board, build and session type.
