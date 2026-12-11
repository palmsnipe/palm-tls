# RSA public exponentiation in one ARM call

The baseline is `cd17458`, which accelerated individual multiplications and
Montgomery reductions. The candidate also moves Montgomery setup and the
entire public exponentiation for exponent 65537 into the ARMlet. Both the
68K bridge and the native image changed. The Full ARM PRC grew from 700,739
to 702,467 bytes. Its ARM image grew from 50,572 to 51,676 bytes.

## TLS 1.3 session opens

Median time from just after TCP connected to handshake completion, in milliseconds.
CloudpilotEmu ran each board at 100 MIPS with a 100 Hz Palm clock. These
results measure the emulated boards. Physical device times remain unmeasured.

| Issuer / server key | Open | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | --- | ---: | ---: |
| RSA-2048 / P-256 | Cold | 570 → 360 | 570 → 370 |
| RSA-2048 / P-256 | Warm | 480 → 270 | 480 → 270 |
| RSA-2048 / RSA-2048 | Cold | 900 → 490 | 910 → 490 |
| RSA-2048 / RSA-2048 | Warm | 810 → 390 | 810 → 390 |
| RSA-4096 / P-256 | Cold | 1,470 → 730 | 1,470 → 730 |
| RSA-4096 / P-256 | Warm | 1,380 → 630 | 1,380 → 630 |
| All three fixtures | Resumed, each | 100 → 100 | 100 → 100 |

Warm medians fell by **43.8%** for one RSA-2048 certificate signature,
**51.9%** when the server also used RSA-2048 for its handshake signature,
and **54.3%** for an RSA-4096 issuer with a P-256 server key. Resumption
skips certificate verification. Resumed means changed by at most 2 ms.

All tests used the unprofiled release client, eight trust anchors,
`TLS_AES_256_GCM_SHA384` and P-256 ECDHE. The issuer signed the server
certificate with RSA PKCS#1 v1.5 and SHA-256. The server used ECDSA or
RSA-PSS with SHA-256 for CertificateVerify. The RSA-4096 fixture reused
the P-256 server key and the seven unrelated roots from the first fixture.

Each emulator session ran five sets of cold full, warm full and resumed
opens. Cold opens included loading the engine and establishing trust.
For each board, build and condition the RSA-2048 fixtures have 15 samples
from three sessions. The supplemental RSA-4096 fixture has five from one
session. Of the 210 baseline opens, 120 were rechecked against the
[previous archive](../2026-12-10-arm-rsa) and 90 were added using the same
frozen build. All 210 candidate opens used the new Full ARM PRC.

All 420 opens passed. The client verified trust and hostname. OpenSSL
logs confirmed the key share, cipher, single ClientHello, expected
signature scheme for 280 full handshakes and reuse for 140 resumptions.
Each client also checked the application exchange outside the timer.

[Samples](handshake-samples.csv) · [Means and ranges](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Fixtures and hashes](handshake-metadata.json)

## Verification and fallback

The following checks are separate from the timing samples.

- Flipping the last bit of the RSA-2048 signature on the P-256 server
  certificate produced `palmTlsStatusHandshakeFailed` on each board.
  Both servers received a `bad_certificate` alert before any application
  request. [Guest results and alerts](rejected-signature.json)
- An RSA-2048 issuer with exponent 3 exercises wolfSSL's fallback. Both
  boards completed five cold, five warm and five resumed opens with a
  P-256 server key. [Fallback check](fallback-smoke.json)
- An RSA-3072 issuer with exponent 65537 and a P-256 server key also
  passed all 30 opens across the two boards. [RSA-3072 check](rsa3072-smoke.json)

The host bridge test injects self-test failures, native errors and
oversized returns. It checks that rejected operations preserve their
inputs for wolfSSL, and that the bridge runs its self-test only once
per engine. The crypto oracle compares all three widths against Python
`pow` on the host, TI925T, PXA255 and PXA270.

## Native work and stack

Let `w` be the number of 32-bit words, `R = 2^(32w)` and `m` the modulus.
For a full-width odd modulus, `R - m` is Montgomery one. Starting there,
`w/2` modular doublings and six Montgomery squarings give `R² mod m`
because `(w/2) × 64 = 32w`. This avoids a division. One multiplication
converts the representative to Montgomery form. Sixteen squarings and a
final multiplication by the original representative compute the result
and convert it back. All operands are public verification values.

The following are absolute Unicorn measurements for one representative
per width. Both XScale models gave the same counts. The baseline has no
equivalent single ARM call. Stack figures include the ARM dispatcher and
exclude the 68K stack and preallocated request buffer.

| Width | ARM instructions | Peak native stack |
| --- | ---: | ---: |
| 2048 | 961,478 | 1,620 B |
| 3072 | 2,080,622 | 2,260 B |
| 4096 | 3,632,320 | 2,900 B |

The probe checks offsets 0–3, preserved input and unused output bytes,
stack balance and rejection of malformed requests. The separate stack
probe uses the aligned representative. Rechecking the older commands
found three extra dispatch instructions per multiply and 40 additional
stack bytes per standalone reduction. Reductions used 61–873 fewer
instructions depending on width.

[Instructions](instructions.csv) · [Stack](stack.csv) ·
[Existing command counts](other-instructions.csv) · [Existing command stack](other-stack.csv)

## Reproduction

Save `PalmTLSArm.prc` and `armc0001.bin` from `cd17458` as `baseline.prc`
and `baseline.bin`. Run `make check` and `make -C library test-arm` on the
candidate. From the repository root in the Unicorn environment, run

```sh
study=library/bench/baselines/2026-12-10-arm-rsa65537
previous=library/bench/baselines/2026-12-10-arm-rsa
image=library/build/palm/armc0001.bin
python3 "$study/count-rsa65537.py" "$image"
python3 "$study/count-rsa65537.py" "$image" --stack
python3 "$previous/count-rsa.py" baseline.bin "$image"
python3 "$previous/count-rsa.py" baseline.bin "$image" --stack
```

For TLS timings, use the local emulator and initialized board sessions.
The runner creates new test keys in its output directory. Keep that
directory private.

```sh
work=$(mktemp -d)
patch -s -o "$work/reproduce-rsa.py" "$previous/reproduce-rsa.py" "$study/reproduce-rsa.patch"
cp "$study/rsa4096-server.patch" "$work/"
python3 "$work/reproduce-rsa.py" --baseline baseline.prc \
  --candidate library/build/palm/PalmTLSArm.prc --emulator "$CP_UARM" \
  --e2 "$E2_SESSION" --tx "$TX_SESSION" --output "$work/results"
```

For the two extra issuer checks, use separate copies of the patched
server with `rsa_keygen_pubexp:3` or `rsa_keygen_bits:3072` and regenerate
the mixed fixture and client for each. For the rejection check, keep the original trust bundle, client
and server key. Flip the low bit of the last byte of the mixed leaf DER,
re-encode it as `server.pem` and restart the server with `--reuse-fixtures`.
