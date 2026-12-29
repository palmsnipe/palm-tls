# Second PXA270 series after PalmTLS 0.1.17

The baseline is [the previous series](../pxa270-after-0.1.17/) at
`4008d68`. [Image hashes and package sizes](images.csv) cover the
baseline and each successive build. Each instruction comparison uses
the immediately preceding build with the same Apple Clang 21 ARMv4T
configuration. Unicorn 2.1.4 counts ARM instructions including dispatch.
These counts do not measure cycles or elapsed time on a physical device.

To reproduce, run from the project root with the Palm toolchain,
Node and the Python ARM test environment on PATH. Run `make check`
and `make -C library test-arm` at each revision and save the contents
of `library/build/palm` in separate directories. Set `a` and `b` to the
previous and current directories, respectively.

```sh
base=library/bench/baselines
study=$base/pxa270-after-4008d68
before=$a/armc0001.bin
after=$b/armc0001.bin
```

## 1. Trust-anchor dates

Read the common year-through-seconds suffix directly and parse the
century separately for GeneralizedTime. Both validity endpoints still
check every digit and the same ranges before accepting a date. The
oracle adds 78 invalid windows on both the import and cache paths.

[Linked decoder measurements](trust.csv) show that for 32 cached
anchors the native date walk fell from 10,980 to 8,676 instructions
(21.0%) on PXA270. Importing the same number of roots fell from
285,222 to 282,918 native instructions (0.8%). Guest counts held
steady. The image grew by 216 bytes.

Use the 32-root P-256 fixture from the earlier trust study or generate
a new one. Use Python 3.12 for the fixture and the ARM test environment
for the counter. Keep the fixture directory private.

```sh
python3.12 "$base/2026-12-11-arm-pem/trust.py" "$work/trust" prepare "$a/PalmTLSArm.prc"
python3 -B "$study/count-trust.py" "$a" "$b" "$(command -v m68k-none-elf-nm)" \
    "$work/trust/fixture/trust.pem"
```

## 2. P-256 field multiplication

Stage the right operand in the existing high half of the product
buffer. Each subsequent row loads its word directly. This adds seven
word stores and removes seven instructions per product. All 64 bytes
are still erased. The image shrank by 32 bytes and the
[stack measurements](p256-stack.csv) were unchanged.

[Aligned PXA270 counts](p256.csv) fell from 43,112 to 42,216 for
128 products, 975,510 to 964,401 for affine peer multiplication
(1.14%), and 966,071 to 952,890 for a valid ECDSA check (1.36%).
[Key generation](keygen.csv) fell from 295,390 to 292,590.
The product probe checked aliases, guards, registers and scratch
clearing. The [window checks](windows.csv) and
[key generation traces](keygen-traces.csv) passed on all three models.

The [median TX time](points/paired-summary.csv) at 100 MIPS fell
from 12.344 to 12.266 ms per peer multiplication over ten pairs
of 64 operations. Four pairs were faster, four tied and two were slower.
The unchanged order control moved by 1.64%, more than the observed
0.63% gain. Treat this timing as inconclusive.

```sh
probe=$base/2026-12-08-arm-p256/count-p256.py
python3 "$probe" "$before" "$after"
python3 "$probe" "$before" "$after" --stack
python3 "$probe" "$before" "$after" --traces
python3 "$base/2026-12-08-arm-p256/check-products.py" "$after" "$b/armlet.o"
python3 "$base/2026-12-11-arm-p256-comb/count-keygen.py" "$before" "$after"
python3 "$base/2026-12-11-arm-p256-window/check-windows.py" "$after" "$b/armlet.o"
python3 "$base/2026-12-11-arm-p256-keygen/trace-keygen.py" "$after"
# Export CP_UARM, E2_SESSION and TX_SESSION and choose a private work directory.
python3.12 -B "$base/2026-12-11-arm-p256-public-inverse/paired.py" \
    "$work/points" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc"
```

## 3. RSA public verification

Process four words per subtraction with the borrow carried between
groups. Copy reduced results in groups of 16 words for the supported
64, 96 and 128 word exponentiation widths. After setup, every
successful Montgomery reduction has already zeroed the low product
words needed by the next square or multiply. The one-time clear
moves to setup. The ARM image shrank by 56 bytes.

All 144 public exponentiation cases across both models used fewer
instructions. The probe also checked invalid inputs. Representative
aligned PXA270 counts for exponent 65537 follow.

| Modulus | [Before](rsa-2.csv) | [After](rsa-3.csv) | Fewer instructions |
| --- | ---: | ---: | ---: |
| 2048 bits | 524,684 | 515,001 | 1.85% |
| 3072 bits | 1,104,654 | 1,092,265 | 1.12% |
| 4096 bits | 1,902,136 | 1,884,649 | 0.92% |

[Stack use before](rsa-2-stack.csv) and [after](rsa-3-stack.csv)
matched. [Component tests](rsa-components.csv) also measured the
standalone reduction path with [unchanged stack use](rsa-components-stack.csv).

```sh
for image in "$before" "$after"
do
    probe=$base/2026-12-10-arm-rsa65537/count-rsa65537.py
    python3 "$probe" "$image"
    python3 "$probe" "$image" --stack
done
probe=$base/2026-12-10-arm-rsa/count-rsa.py
python3 "$probe" "$before" "$after"
python3 "$probe" "$before" "$after" --stack
```

## 4. AES-GCM records

Use the register-based column loads in the final AES round, advance
the key as each word is loaded and start GHASH directly with its first
pair of table entries. The initial accumulator is zero. Unroll the
four-word full-tag operations. Decryption still checks the entire tag
before writing plaintext. Table sizes and the fallback paths are unchanged.

All 112 [key and short-record measurements](aes.csv) improved across
both XScale models. The image grew by 112 bytes. The measured stack
depths stayed the same. [Bulk measurements](bulk.csv) leave the
stack columns blank for cases where the probe only counted instructions.

| PXA270, cached key, aligned | Before | After | Fewer instructions |
| --- | ---: | ---: | ---: |
| AES-128 seal, 37 B | 6,032 | 5,884 | 2.45% |
| AES-128 open, 37 B | 6,044 | 5,892 | 2.51% |
| AES-256 seal, 37 B | 7,344 | 7,180 | 2.23% |
| AES-256 open, 37 B | 7,356 | 7,188 | 2.28% |
| AES-128 seal, 16 KiB | 1,220,742 | 1,196,090 | 2.02% |
| AES-128 open, 16 KiB | 1,220,754 | 1,196,098 | 2.02% |

```sh
python3 "$base/2026-12-14-arm/count-gcm.py" "$before" "$after"
python3 "$base/2026-12-11-arm-clear/count-operations.py" "$before" "$after"
```

## 5. HMAC-SHA256 and HMAC-SHA384

Use one eight-word loop to convert both inner pads to outer pads in
place. The existing word clearing routine zeros the padding between
the outer digest and the length field. The full workspace is still
cleared on return. The ARM image shrank by 8 bytes.

| Aligned PXA270 HMAC, key and message lengths | Before | After | Instructions saved |
| --- | ---: | ---: | ---: |
| [SHA-256](sha256.csv), 32 B each | 8,032 | 7,956 | 76 (0.95%) |
| [SHA-384](sha512.csv), 48 B each | 29,000 | 28,815 | 185 (0.64%) |

The [SHA-256 stack probe](sha256-stack.csv) measured 544 bytes
for HMAC and the [SHA-384 probe](sha512-stack.csv) measured 752
before and after. Plain SHA operations were unchanged. The SHA-256
CSVs retain the plain hash cases and eight representative pairs of
key and message lengths at all offsets. The SHA-384 and SHA-512
CSVs retain the full default set.

```sh
python3 "$study/count-hmac.py" "$before" "$after"
for probe in "$base/2026-12-08-arm-sha256/count-sha256.py" \
             "$base/2026-12-10-arm-sha512/count-sha512.py"
do
    python3 "$probe" "$before" "$after"
    python3 "$probe" "$before" "$after" --stack
done
python3 "$base/2026-12-08-arm-sha256/count-sha256.py" "$before" "$after" --all-hmac
python3 "$base/2026-12-08-arm-sha256/check-sha256.py" "$after" "$b/armlet.o"
```

The [exhaustive length sweep](hmac.csv) checked 31,200 SHA-256
and 57,792 SHA-384 HMACs per image against Python at offsets 0 to 3
on PXA270. The savings were the same for every length in each family.
The separate SHA-256 sweep covered both XScale models.

## Combined results against 4008d68

All five rounds passed `make check` and the ARM oracle tests on TI925T,
PXA255 and PXA270. Across seven profiles at each revision the only
resource that changed was `armc` 1 in the four ARM libraries. The image
grew from 60,188 to 60,420 bytes (+232). The Full ARM PRC grew from
719,813 to 720,045 bytes.

### TLS 1.3 on the Palm TX emulator

| Open type | Starting mean | Round 5 mean | Mean time saved | Median, both builds |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 138.50 ms | 137.00 ms | 1.08% | 130 ms |
| Warm full | 65.00 ms | 65.00 ms | 0% | 60 ms |
| Resumed | 43.50 ms | 43.25 ms | 0.57% | 40 ms |

Each mean covers 40 opens per build. The unprofiled client measured
session open through handshake completion at 100 MIPS. Cold opens
include engine loading after a purge. Warm full opens reuse the loaded
engine with session resumption disabled. TCP setup, application I/O
and teardown fall outside the timer.

Both chains used eight roots, P-256 key exchange, a P-256 server key
and `TLS_AES_256_GCM_SHA384`. The issuer was P-256 in one fixture and
RSA-2048 in the other. Four matched launch pairs per fixture alternated
the first build. Each launch measured five sequences of cold, warm and
resumed opens. No other cp-uarm process was detected at launch.
The local OpenSSL server confirmed 160 full handshakes and 80 resumptions.

Four of eight cold launch pairs improved, three tied and one slowed.
For the RSA-issued chain both warm and resumed means rose by 0.5 ms.
All pooled median and 90th percentile times were unchanged. With a
10 ms guest clock tick this run provides little evidence of an
end-to-end change. Physical Palm hardware may behave differently.

[All 240 samples](tls-samples.csv) · [Issuer breakdown](tls-comparison.csv) ·
[Build, fixture and result hashes](tls-checks.json)

Set `old` and `new` to the starting and final Full ARM PRCs, respectively.
Use a fresh private working directory, export `CP_UARM` and point
`E2_SESSION` and `TX_SESSION` at private initialized session copies.
The common runner takes both paths and launches only the TX here.
Append `--check` to revalidate saved runs against both binaries.

```sh
python3.12 -B "$base/2026-12-14-arm-trust/paired.py" \
    --baseline "$old" --candidate "$new" --emulator "$CP_UARM" \
    --e2 "$E2_SESSION" --tx "$TX_SESSION" --board tx \
    --repeats 4 --anchors 8 --port 25443 --output "$work/paired"
```

### Short native calls

The [offline tests](records/paired-summary.csv) timed both images in
one Palm OS application, alternating execution order and swapping
resource slots at the next launch. Each TX median covers ten batches
per image. AES and HMAC used 4,096 calls per batch and ChaCha used 8,192.
The table reports microseconds per call.

| Operation | Start | Round 5 | Faster / tied / slower pairs |
| --- | ---: | ---: | ---: |
| Uncached AES-128-GCM seal, 37 B | 95.21 | 93.99 | 4 / 6 / 0 |
| HMAC-SHA256, 32 B | 84.23 | 83.01 | 4 / 3 / 3 |
| ChaCha20-Poly1305 seal, 37 B | 34.18 | 33.57 | 3 / 4 / 3 |

The unchanged ChaCha control moved by 1.79%, more than either modified
operation. These [batch timings](records/paired-samples.csv) cannot
resolve the small instruction savings reliably.

```sh
python3.12 -B "$base/2026-12-11-arm-clear/paired.py" "$work/records" "$old" "$new"
```

### Additional interoperability checks

The final Full ARM PRC also passed the Palm TX handshake regression
suite with 32 trust anchors. The server confirmed 20 full and ten
resumed TLS 1.3 probes with ChaCha20-Poly1305 and one ClientHello
each, plus a full and a resumed TLS 1.2 connection. The guest checked
trust ownership, hostname handling, bad CA rejection, purge, opening
cancellation and cooperative slot isolation. These profiled results
are excluded from the timing comparison.

```sh
cat > "$work/chacha.cnf" <<'EOF'
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_section
[ssl_section]
system_default = tls_defaults
[tls_defaults]
Ciphersuites = TLS_CHACHA20_POLY1305_SHA256
EOF
OPENSSL_CONF="$work/chacha.cnf" python3.12 -B library/bench/run-handshake.py \
    --emulator "$CP_UARM" --session "$TX_SESSION" --output "$work/chacha-regression" \
    --port 24543 --server-python "$(command -v python3.12)" --anchors 32 --mips 100 --runs 1
```
