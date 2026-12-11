# Faster public RSA squaring on ARM

The ARMlet uses 22 squarings and two ordinary multiplications for a
public RSA operation with exponent 65537. Compared with `c34de3a`,
each square now computes the products of distinct limbs only once.
This helps with a new RSA issuer signature and the server's live
RSA-PSS handshake signature. The [issuer cache](../2026-12-11-arm-rsa-cert-cache)
already skips repeated checks of identical RSA/SHA-256 certificates on
warm full connections.

## Public RSA operations on Palm OS

The offline test timed batches of calls through `PceNativeCall` at
100 MIPS in cp-uarm. Each cell gives the median milliseconds per
public operation, pooling five batches in each of the first two
sessions per build and board. We used the same operands and benchmark
code for both native images.

| Width | Calls per batch | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: | ---: |
| 2048 | 64 | 9.844 → 8.203 | 11.563 → 9.375 |
| 3072 | 32 | 20.938 → 17.500 | 25.156 → 19.688 |
| 4096 | 16 | 36.563 → 30.625 | 42.813 → 33.750 |

The E2 used **16.2–16.7% less time**. All four E2 sessions kept
both 16 KiB control medians within 5% of the
[historical reference](../2026-12-08-arm-sha256/offline-metadata.json).
**Treat the TX timings as indicative.** All five TX sessions exceeded
that range for AES-GCM, and two also did for ChaCha20-Poly1305.
Other emulator processes were active on the host. The TX candidate
ran three times because of the timing flags. Including its third
session changes only the TX RSA-4096 candidate median, to 33.125 ms.
The [raw samples](offline-samples.csv) include every session with
its flags. [Both comparisons](offline-summary.csv) · [Build and session hashes](offline-metadata.json)

## TLS 1.3 opens

The RSA-4096 issuer with a P-256 server key showed the clearest change.
The median time reported by the TLS engine for a cold handshake fell
from 210 to 200 ms on both boards. The application also times the
complete open from an established TCP connection, including engine
loading. Each cell compares 15 cold opens per build.

| Cold open, RSA-4096 issuer | Baseline mean | Candidate mean | Median |
| --- | ---: | ---: | ---: |
| Tungsten E2 | 246.67 ms | 236.00 ms | 240 → 240 ms |
| Palm TX | 248.67 ms | 243.33 ms | 250 → 240 ms |

With RSA-2048 issuer and server keys the mean cold open fell from
221.33 to 217.33 ms on the E2 and from 224.00 to 220.67 ms on the TX.
Median cold and warm opens for this chain stayed at 220 and 110 ms.
All warm and resumed medians were unchanged across all four chains.
The guest clock advances in 10 ms ticks. Differences smaller than a
tick in the means are sensitive to scheduling and host load.

There were 720 successful opens in 48 emulator sessions. Each session
ran five sets of cold full, warm full and resumed opens using the Full
ARM release benchmark, P-256 ECDHE, eight trust anchors and
`TLS_AES_256_GCM_SHA384`. The client purged its caches before each set.
The timer excludes application exchange and close. The server confirmed
a single ClientHello per connection, 360 live ECDSA signatures, 120
live RSA-PSS signatures and 240 resumptions.

We rechecked the [previous study's](../2026-12-11-arm-rsa-cert-cache)
300 candidate samples against the original databases, server logs and
library hash. Two additional sessions per board with the RSA-4096 issuer
brought the baseline to 360 opens. The candidate ran all 360 opens
with matching fixtures and sessions. Some unrelated emulators ran on
the same host. The comparison includes every TLS timing sample.
[Raw observations](handshake-samples.csv) · [Per-chain statistics](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Provenance](handshake-metadata.json)

In separate [verification checks](smoke-checks.json), the Browser
profile completed 30 opens with an RSA-2048 server. After two valid
full connections, both Full ARM clients rejected a one-bit change in
the issuer signature before sending application data. Both then
accepted the original certificate with a fresh context.

## Native instructions and memory

Unicorn ran command 20 on both PXA255 and PXA270 with the same
full-width inputs as the offline test. Both models gave these counts
per public operation, including setup and conversion.

| Width | Baseline | Candidate | Fewer instructions | Peak stack, both builds |
| --- | ---: | ---: | ---: | ---: |
| 2048 | 961,478 | 797,232 | 17.08% | 1,620 B |
| 3072 | 2,080,622 | 1,690,744 | 18.74% | 2,260 B |
| 4096 | 3,632,320 | 2,921,066 | 19.58% | 2,900 B |

The [instruction probe](instructions.csv) checks six input patterns per
width at offsets 0–3, malformed requests, preserved input, unused output
and stack balance. The [stack trace](stack.csv) covers the aligned
representative, including the dispatcher. The separate probes for generic
multiplication, wide RSA multiplication and Montgomery reduction matched
the baseline in all 152 cases for both instructions and stack use.

The native image grew by 176 bytes, from 51,676 to 51,852. Full ARM grew
from 704,047 to 704,223 bytes. Only `armc:1` changed in each ARM package.
The four engine ELF files and all standalone 68K resources are identical.

## Arithmetic and correctness

With `w` 32-bit limbs, the square needs `w(w+1)/2` limb multiplications
instead of `w²`. Row `i` starts at product word `2i+1` and multiplies
limb `i` by the following `w-i-1` limbs. It stores the carry at `w+i`,
initializing the next word for the following row. The low half of the
product buffer is already zero. The final high word is set to zero
before the merge.

Each 64-bit pair takes twice the accumulated cross terms plus the
corresponding limb square and incoming carry. The outgoing carry adds
the bit shifted out by doubling to the overflow bit of the addition.
It can reach two. Even the largest limb square plus two fits in 64 bits.
The existing Montgomery reducer receives the full product.

The [crypto oracle](../../../tests/crypto_oracle_test.py) compares
against Python `pow`. Its 84 RSA-65537 cases include odd full-width
moduli, near-modulus values, alternating limbs, long carry chains and
invalid requests. All passed on the host and in the TI925T, PXA255
and PXA270 instruction emulators.

## Reproduction

Run `make check` at `c34de3a` and save the Full ARM library and
`armc0001.bin` as `baseline.prc` and `baseline.bin`. Run `make check`
and `make -C library test-arm` on the candidate. From the repository
root, with the Unicorn environment active, run

```sh
study=library/bench/baselines/2026-12-11-arm-rsa-square
probe=library/bench/baselines/2026-12-10-arm-rsa65537/count-rsa65537.py
other=library/bench/baselines/2026-12-10-arm-rsa/count-rsa.py
prc=library/build/palm/PalmTLSArm.prc
image=library/build/palm/armc0001.bin
for file in baseline.bin "$image"; do
  python3 -B "$probe" "$file"
  python3 -B "$probe" "$file" --stack
done
python3 -B "$other" baseline.bin "$image"
python3 -B "$other" baseline.bin "$image" --stack
```

For the [offline benchmark](offline-rsa65537.py), supply cp-uarm and
initialized E2 and TX images. Use private storage for emulator backups
and generated test keys.

```sh
work=$(mktemp -d)
python3 -B "$study/offline-rsa65537.py" --baseline baseline.prc \
  --candidate "$prc" --emulator "$CP_UARM" --e2 "$E2_SESSION" \
  --tx "$TX_SESSION" --output "$work/offline"
```

For TLS, follow the
[four-chain procedure](../2026-12-10-arm-import/README.md#reproduction)
with both Full ARM PRCs. Before launching the generated runner, change
`('mixed4096', 1, '0403')` to `('mixed4096', 3, '0403')` so every
fixture runs three times per board and build.
Use the RSA-2048 server fixture and a client bound to
`PalmTLSArm-Browser.prc` for the additional Browser check. Repeat the
[one-bit signature test](../2026-12-11-arm-rsa-cert-cache/README.md#reproduction)
with the candidate Full ARM library and a fresh controls directory.
