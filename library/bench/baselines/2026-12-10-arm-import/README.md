# Faster binary integer import on Palm OS 5

The baseline is `01f901d`, which moved RSA public exponentiation into one
ARM call. On ARM devices, wolfSSL still reads certificate keys, signatures
and elliptic curve values in 68K code under PACE. The candidate packs
the input directly into 16-bit digits. The native ARM image is identical
in both builds.

## TLS 1.3 session opens

The table shows median times in milliseconds on CloudpilotEmu at 100 MIPS.
The timer starts after TCP connects and stops at handshake completion.
Cold opens include loading the engine and setting up trust. Warm opens
perform a full handshake with the engine already loaded. Both emulated
boards had the same warm medians. Physical device times remain unmeasured.

| Issuer / server key | E2 cold (PXA255) | TX cold (PXA270) | Warm on both | Warm time saved |
| --- | ---: | ---: | ---: | ---: |
| RSA-2048 / P-256 | 360 → 220 | 370 → 230 | 270 → 130 | 51.9% |
| RSA-2048 / RSA-2048 | 490 → 230 | 490 → 230 | 390 → 140 | 64.1% |
| RSA-4096 / P-256 | 730 → 260 | 730 → 260 | 630 → 160 | 74.6% |
| P-256 / P-256 | 240 → 210 | 240 → 210 | 130 → 110 | 15.4% |

Resumed medians fell from 100 to 80 ms, except for the E2 P-256 control
which fell from 90 to 80 ms. The mean savings were 10.7–14.0 ms, close
to the 10 ms resolution of the Palm clock. Resumed handshakes skip
certificate verification but still negotiated a P-256 key share.

The unprofiled Full ARM client used eight trust anchors, P-256 ECDHE
and `TLS_AES_256_GCM_SHA384`. RSA issuers signed with PKCS#1 v1.5 and
SHA-256. The RSA server used RSA-PSS for CertificateVerify and the
P-256 servers used ECDSA. Each fixture stayed fixed between builds.
The P-256 control used only P-256 roots.

Each session started from a fresh copy of its board image and ran five
sets of cold, warm and resumed opens. Each board, build and condition has
15 observations across three sessions, except the supplemental RSA-4096
fixture with five observations in one session. The 210 RSA-chain baseline
observations and their guest databases and server logs were rechecked
against the [previous study](../2026-12-10-arm-rsa65537). The remaining
90 baseline opens and all 300 candidate opens were measured for this study.

All 600 opens passed. The client checked the CA chain, hostname and
application exchange. OpenSSL logs confirmed the selected cipher, one
ClientHello, the key share, 400 full-handshake signatures and 200 resumptions.
Application data and session close were outside the timer.

[Samples](handshake-samples.csv) · [Means and ranges](handshake-summary.csv) ·
[Changes](handshake-comparison.csv) · [Builds, fixtures and hashes](handshake-metadata.json)

## Import cost and compatibility

The generic importer shifts all accumulated digits left by eight bits
for each new byte. The new loop reads an optional leading byte and
then stores one pair of bytes per digit, from most to least significant.
Byte loads also work at odd addresses. wolfSSL still clears the integer,
checks lengths, truncates excessively long input and removes leading zero
digits. Inputs filling the entire digit array retain the original loop.
At that boundary the pinned implementation can fail on the last shift,
leaving a partial result that the tests also check.

The table counts instructions for one `fp_read_unsigned_bin` call in the
linked TLS 1.3 engine, using an aligned, full-width value. These are 68000
guest instructions executed by Unicorn. PACE translation and device cycle
costs are outside this measurement.

| Input | Baseline | Candidate |
| --- | ---: | ---: |
| 256 bits | 5,476 | 752 |
| 384 bits | 10,036 | 824 |
| 2048 bits | 197,444 | 1,760 |
| 3072 bits | 431,044 | 2,336 |
| 4096 bits | 754,756 | 2,912 |

The [linked probe](count-import.py) checks all four ARM engines, including
odd input addresses, leading zeros and the maximum signed 16-bit length.
Across the [measured cases](instructions.csv), the deepest stack write
fell from 58 to 42 bytes below the entry stack pointer. The host test
compares 4,998 cases with generic TFM and Python at both digit capacities.

The Full ARM library grew from 702,467 to 702,707 bytes, 80 bytes per
engine. Modern grew by 160 bytes and TLS13 and Browser by 80 bytes each.
The Browser linker moves its P-256 bridge from `.tls3` to `.tls5` to
keep each segment within 65,000 bytes. All resources in the 68K-only
libraries were identical across builds.

In [separate checks](smoke-checks.json), the Browser PRC completed 15
TLS 1.3 opens on each board using the mixed RSA-2048 and P-256 chain.
Flipping the final bit of that certificate's signature caused the Full
ARM client to reject the first open on both boards. Each server received
a `bad_certificate` alert before application data.

## Reproduction

Run `make check` at `01f901d` and save `library/build/palm/PalmTLSArm.prc`
as `baseline.prc` and the four ELF files from `library/build/palm/arm` in
`baseline-arm/`. Run `make check` and `make -C library test-arm` on the
candidate. From the repository root with the Unicorn dependencies and
Palm toolchain on your path, run

```sh
study=library/bench/baselines/2026-12-10-arm-import
python3 "$study/count-import.py" baseline-arm library/build/palm/arm \
  "$(command -v m68k-none-elf-nm)"
```

For the session measurements, use a Python build with TLS 1.3 support,
the local emulator and initialized E2 and TX board sessions. The runner
uses the existing RSA fixture patches. Keep the generated test keys and
session copies in the private working directory.

```sh
work=$(mktemp -d)
previous=library/bench/baselines/2026-12-10-arm-rsa
patch -s -o "$work/run.py" "$previous/reproduce-rsa.py" "$study/reproduce-import.patch"
python3 "$work/run.py" --baseline baseline.prc \
  --candidate library/build/palm/PalmTLSArm.prc --emulator "$CP_UARM" \
  --e2 "$E2_SESSION" --tx "$TX_SESSION" --output "$work/results"
```
