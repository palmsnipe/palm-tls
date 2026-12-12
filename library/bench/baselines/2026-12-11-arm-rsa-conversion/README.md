# Direct Montgomery conversion for public RSA on ARM

Compared with `7d13372`, median time for a public RSA-65537 operation
fell by **28.33–29.73%** in cp-uarm. All 60 paired batches favored the
new ARMlet. Both emulated boards ran at 100 MIPS. Physical XScale
timings may differ.

## Paired Palm measurements

Times are median guest milliseconds per public operation, including
`PceNativeCall`, conversion, exponentiation and output. This measures
the arithmetic portion of signature verification. The certificate
parser and signature padding checks run outside this benchmark.

| Width | Calls per batch | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: | ---: |
| 2048 | 64 | 8.125 → 5.781 (−28.85%) | 9.375 → 6.719 (−28.33%) |
| 3072 | 32 | 17.344 → 12.188 (−29.73%) | 19.688 → 14.063 (−28.57%) |
| 4096 | 16 | 29.375 → 20.938 (−28.72%) | 34.063 → 24.375 (−28.44%) |

The [Palm timing app](paired.py) loads both native images in one guest
and warms them up before timing each width. Five pairs of batches
alternate which image runs first. A second session per board swaps the
resource slots, giving ten pairs per board and width. The app checks
the return length on every call and the full request buffer against
a Python reference after each batch. Across the four sessions it timed
4,480 calls. No other cp-uarm process was detected at the four launches.
Percentages use unrounded medians.

[Samples](paired-samples.csv) · [Summary](paired-summary.csv) · [Hashes and checks](paired-checks.json)

## TLS 1.3 connections

The largest change was in cold opens with an RSA-4096 issuer and a
P-256 server. Mean latency fell by **11.33 ms on the E2 and 16.00 ms
on the TX**. The median fell from 170 to 160 ms on E2 and from 180 to
160 ms on TX. Each row below compares 15 cold opens per build and board
against `7d13372`. Cold opens include engine load and trust setup.

| Issuer and server | E2 mean ms | TX mean ms |
| --- | ---: | ---: |
| RSA-4096 and P-256 | 176.00 → 164.67 (−6.44%) | 183.33 → 167.33 (−8.73%) |
| RSA-2048 and RSA-2048 | 156.00 → 150.00 (−3.85%) | 162.67 → 155.33 (−4.51%) |
| RSA-2048 and P-256 | 148.00 → 146.67 (−0.90%) | 156.00 → 148.67 (−4.70%) |
| P-256 and P-256 | 140.00 → 139.33 (−0.48%) | 146.00 → 144.00 (−1.37%) |

On a warm full open the existing [issuer signature cache](../2026-12-11-arm-rsa-cert-cache)
can skip the RSA issuer check. The RSA-2048 server still needs to sign
the live handshake. For this chain, mean warm full latency fell from
75.33 to 72.67 ms on E2 and from 73.33 to 70.00 ms on TX. The warm
median stayed at 70 ms in every fixture. With an RSA-4096 issuer and
P-256 server, the warm means rose by 1.33 ms and 2.00 ms respectively.

| All four fixtures, 60 opens per cell and build | E2 mean ms | TX mean ms |
| --- | ---: | ---: |
| Cold full | 155.00 → 150.17 | 162.00 → 153.83 |
| Warm full | 70.33 → 69.50 | 68.67 → 68.50 |
| Resumed | 44.33 → 44.67 | 45.67 → 43.33 |

The [client](../../release.c) timed the Full ARM package from TCP
connection through TLS readiness, excluding application I/O and close.
Each board and build used three sessions per chain and five cold,
warm and resumed triples per session. All used P-256 ECDHE, eight
trust anchors and `TLS_AES_256_GCM_SHA384`. We revalidated the 360
baseline opens from the [AES-GCM study](../2026-12-11-arm-aes-keys)
and ran the same fixtures with the candidate. Guest results and server
logs confirmed 360 ECDSA signatures, 120 RSA-PSS signatures and 240
resumptions, with one ClientHello per connection.

Other cp-uarm processes were observed during 23 of 24 baseline sessions
and 3 of 24 candidate sessions. The guest clock advances by 10 ms.
Timing changes in the P-256 control and resumed opens give an indication
of measurement noise. Neither invokes the new RSA operation. The
paired batches provide a more direct measure of its cost.

[Open samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Run metadata](handshake-metadata.json)

## Arithmetic, instructions and memory

Command 20 verifies public RSA signatures with exponent 65537. For
`w` words, let `B = 2^32` and `R = B^w`. The previous setup computed
`R² mod m` using `w/2` doublings and six Montgomery squares, then
multiplied by the original input. The ARMlet now converts the input
directly to `xR mod m` with `w` shifts of one word each. The 16
Montgomery squares and the final multiplication by the ordinary input
are unchanged.

At each shift, the ARMlet estimates the quotient of `Bx` by the modulus
using a reciprocal of the leading two modulus words rounded up. The
estimate is never too large and is at most two units low. Adding a
multiple of `R − m` lets the existing multiply-add routine subtract the
estimated multiple of `m`. The correction loop is variable time and
only used on public operands. All intermediate values fit in the
existing product buffer. The bridge, request format, lazy known-answer
test and software fallback are unchanged.

Both Unicorn CPU models gave these counts for the representative
inputs used by the Palm app, including dispatch and conversion.

| RSA width | Baseline instructions | Candidate instructions | Fewer | Peak native stack |
| --- | ---: | ---: | ---: | ---: |
| 2048 | 797,241 | 567,840 | 28.77% | 1,644 → 1,628 B |
| 3072 | 1,690,753 | 1,200,212 | 29.01% | 2,284 → 2,268 B |
| 4096 | 2,921,075 | 2,071,204 | 29.09% | 2,924 → 2,908 B |

The [instruction probe](instructions.csv) used six operand patterns
per width and four request alignments. All 144 comparisons used fewer
instructions. The [stack probe](stack.csv) measured touched and
reserved bytes for the aligned full-width operands. All 152 control
cases for generic multiplication, wide RSA multiplication and
Montgomery reduction matched the baseline for instructions and stack.

The [package checks](package-checks.json) show that only `armc:1`
changed in each ARM profile. The native image grew by 176 bytes to
54,060 and the Full ARM package grew to 711,789 bytes. All four
linked ARM engine ELF files and the standalone 68K resources were
byte-identical to the baseline.

## Tests and reproduction

The [host tests](../../../tests/rsa_public_bridge_test.py) compare
1,224 direct conversions with Python integer arithmetic. They check
read-only inputs and guards around the scratch buffer. They also
passed with AddressSanitizer and UndefinedBehaviorSanitizer. The
[crypto oracle](../../../tests/crypto_oracle_test.py) runs 108 RSA
cases per backend including rejection paths, the reciprocal rounding
boundary, a carry out of the top two modulus words and bases that map
to one. We ran the host, TI925T, PXA255 and PXA270 backends.

The [Browser package](smoke-checks.json) passed ten full RSA-PSS opens
and five resumptions per board. An additional [profile](mixed-profile.csv)
with an RSA-2048 issuer, P-256 server and AES-128-GCM covers 120 opens
across both builds. Both boards passed the [regression checks](mixed-checks.json)
for trust ownership, hostname handling and bad CAs, purge, cancellation,
slot isolation and full and resumed TLS 1.2.

Build `7d13372` with `make check` and `make -C library profiles`. Save
`library/build/palm/PalmTLSArm.prc` and `library/build/palm/armc0001.bin`
as `baseline.prc` and `baseline.bin`. Repeat the build for the candidate
and run `make -C library test-arm`. With the project Unicorn environment
active, run these probes from the candidate repository root.

```sh
base=library/bench/baselines
probe="$base/2026-12-10-arm-rsa65537/count-rsa65537.py"
other="$base/2026-12-10-arm-rsa/count-rsa.py"
image=library/build/palm/armc0001.bin
for file in baseline.bin "$image"; do
  python3 -B "$probe" "$file"
  python3 -B "$probe" "$file" --stack
done
python3 -B "$other" baseline.bin "$image"
python3 -B "$other" baseline.bin "$image" --stack
```

For the paired test, export `CP_UARM`, `E2_SESSION` and `TX_SESSION`
with the executable and initialized session paths. Keep guest backups,
session copies and generated keys in private storage.

```sh
work=$(mktemp -d)
study=library/bench/baselines/2026-12-11-arm-rsa-conversion
python3 -B "$study/paired.py" "$work/paired" baseline.prc \
  library/build/palm/PalmTLSArm.prc
```

For the [four TLS fixtures](../2026-12-10-arm-import/README.md#reproduction),
change `('mixed4096', 1, '0403')` to `('mixed4096', 3, '0403')` in the
generated runner before launching it. For the Browser test, use the RSA
server fixture and [bind the client](../../bind-release-image.py) to
`PalmTLSArm-Browser.prc`. Use the [handshake profiler](../../README.md#full-and-resumed-tls-13-handshakes)
for the AES-128 regression runs.
