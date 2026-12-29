# PXA270 optimizations after PalmTLS 0.1.17

[Builds and PRC sizes](images.csv) start at a local build of v0.1.17.
Each round compares against its immediate parent using the same Apple
Clang 21 ARMv4T configuration. The CPU counters use Unicorn 2.1.4 to
measure executed ARM instructions including dispatch. These counts
do not measure hardware cycles or full connection latency.

To reproduce from the repository root, put the Palm toolchain, Node
and the ARM test Python environment on PATH. Run `make check` and
`make -C library test-arm` at each revision. Save the contents of
`library/build/palm` in a separate directory per build. Set `a` and
`b` to the previous and current directories for each comparison.

```sh
base=library/bench/baselines
before=$a/armc0001.bin
after=$b/armc0001.bin
```

## 1. AES-GCM key preparation

Expanding four words at a time moves key schedule decisions out of
the per-word loop. [AES-GCM counts](aes.csv) show that on PXA270
an aligned AES-128 preparation fell from 2,964 to 2,593 instructions
(12.5%) and AES-256 fell from 3,622 to 3,056 (15.6%). A 37-byte
record using an existing schedule took the same number of instructions.
The image shrank by 40 bytes and measured stack usage was unchanged.

```sh
python3 "$base/2026-12-14-arm/count-gcm.py" "$before" "$after"
```

## 2. Short ChaCha20-Poly1305 records

Reuse the aligned tag buffer for the length block, finish Poly1305
into local words, process four tag elements per loop and wipe the
combined workspace. The client still checks every tag byte before
decrypting. All 100 [PXA270 cases](chacha.csv) saved 60–72 instructions.
A 37-byte aligned seal fell from 2,586 to 2,526 instructions. An aligned
63-byte open fell from 2,733 to 2,673. [Stack usage](chacha-stack.csv)
was unchanged and the image grew by eight bytes.

```sh
probe=$base/2026-12-14-arm/short-records.py
python3 "$probe" "$before" "$after"
python3 "$probe" "$before" "$after" --stack
```

## 3. SHA-384 and SHA-512

Four rotating slots in the existing frame let the compressor store
two state words together and load another pair together. Processing
four rounds per loop also saves branches. This saves 433 instructions
per block in [the measured cases](sha512.csv). An aligned four-block
PXA270 transform fell from 29,983 to 28,251 instructions (5.8%).
HMAC-SHA384 with a 48-byte key and 48-byte message fell from 30,732
to 29,000. The image grew by 448 bytes with [no additional stack
use](sha512-stack.csv). On each of TI925T, PXA255 and PXA270 the
extended probe checked 496 input lengths and 1,024 raw transforms.

```sh
sha=$base/2026-12-10-arm-sha512
python3 "$sha/count-sha512.py" "$before" "$after"
python3 "$sha/count-sha512.py" "$before" "$after" --stack
python3 "$sha/check-sha512.py" "$after" "$b/armlet.o" library/build/host/armlet_oracle.so
```

## 4. Public CA certificate decoding

Check 16 bytes at a time for possible PEM markers, then resolve hits
in byte order. A signed indexed load produces either a Base64 digit
or the invalid sentinel in one instruction. The oracle includes 512
additional cases for markers across a whole group, including inputs
that trigger the filter before the real marker.

The linked TLS 1.3 PemToDer probe decoded the same 12,200 DER bytes
from 32 roots. With [LF](pem-lf.csv) the PXA270 native count fell
from 188,514 to 150,338 instructions (20.3%). With [CRLF](pem-crlf.csv)
it fell from 189,666 to 152,258 (19.7%). Guest instruction counts and
the controls with ARM disabled stayed the same. The image grew by 32
bytes.

Use a private 32-root fixture. Regenerating it may change byte counts.
The probe expects the linked ELF next to each saved native image.

```sh
python3 "$base/2026-12-11-arm-pem/trust.py" "$work" prepare "$a/PalmTLSArm.prc"
for dir in "$a" "$b"; do cp "$dir/arm/library-tls13.elf" "$dir/"; done
awk '{printf "%s\r\n",$0}' "$work/fixture/trust.pem" > "$work/crlf.pem"
for bundle in "$work/fixture/trust.pem" "$work/crlf.pem"; do
    python3 "$base/2026-12-14-arm-2/count-pem.py" "$a" "$b" "$bundle" "$(command -v m68k-none-elf-nm)"
done
```

## 5. P-256 coordinate selection

The private table scan reads each eight-word coordinate in groups
of three, three and two. Keeping the public row count and skip in one
register frees a third load destination. Processing four rows per
iteration reduces loop overhead. The selection controls register moves
only. Every row is still read.

On PXA270 [key generation](keygen.csv) with a nonzero draw fell from
301,638 to 295,390 instructions (2.1%). [Affine multiplication](p256.csv)
fell from 292,688 to 286,440 for the generator and from 979,080 to
975,510 for the peer point. The image grew by 160 bytes with
[unchanged stack use](p256-stack.csv). The PXA models passed the
field and private-scalar trace comparisons. On all three models the
[window probe](windows.csv) covered every signed digit at each of 51
positions, and [key generation traces](keygen-traces.csv) matched
across eight nonzero draws per model.

```sh
probe=$base/2026-12-08-arm-p256/count-p256.py
python3 "$probe" "$before" "$after"
python3 "$probe" "$before" "$after" --stack
python3 "$probe" "$before" "$after" --traces
python3 "$base/2026-12-11-arm-p256-comb/count-keygen.py" "$before" "$after"
python3 "$base/2026-12-11-arm-p256-window/check-windows.py" "$after" "$b/armlet.o"
python3 "$base/2026-12-11-arm-p256-keygen/trace-keygen.py" "$after"
```

## Combined results on the Palm TX

The baseline is a local build of the v0.1.17 source with the same
compiler as round five. The published CI build uses a different
toolchain. All five rounds passed `make check` and the TI925T, PXA255
and PXA270 crypto tests. Only the native `armc:1` resource changed
in the four ARM profiles. The three 68K profiles retained identical
resources. The ARM image grew from 59,580 to 60,188 bytes.

### TLS 1.3 opens

| Mean elapsed time | v0.1.17 | Round 5 | Time saved |
| --- | ---: | ---: | ---: |
| Cold full | 142.00 ms | 136.25 ms | 4.05% |
| Warm full | 68.00 ms | 64.50 ms | 5.15% |
| Resumed | 46.50 ms | 43.50 ms | 6.45% |

[All 240 samples](tls-samples.csv) ran on the Palm TX (PXA270) emulator
at 100 MIPS. Each mean covers 40 opens per version with eight roots,
P-256 key exchange and `TLS_AES_256_GCM_SHA384`. Half used a P-256
issuer and half used RSA-2048 with a P-256 server key. Four pairs
of launches per issuer alternated which version ran first. Each
launch used five sequences of cold, warm and resumed handshakes.
No other cp-uarm process was running at any launch.

The unprofiled client measured session open through handshake completion
against a local OpenSSL server. Cold opens included the engine load after
a purge. Warm full opens kept the engine loaded with resumption disabled.
The server confirmed all 160 full handshakes and 80 resumptions. TCP
setup, application I/O and teardown were outside the timer.

Cold means fell in six of eight launch pairs. Each pooled mean shifted
by less than one 10 ms guest clock tick. The size of the change is
uncertain, particularly for resumed opens. These results describe
the emulator and its local server. Physical Palm timings may differ.
[Issuer breakdown and percentiles](tls-comparison.csv) ·
[Binary and fixture hashes](tls-checks.json)

Set `old` and `new` to the round 0 and round 5 Full ARM PRCs and `CP_UARM`
to the emulator. Set `TX_SESSION` and `E2_SESSION` to private initialized
session copies. The shared runner takes both paths and only launches
the TX with `--board tx`. Use a fresh private working directory and a
Python build with TLS 1.3 support. Append `--check` to revalidate the
saved runs. Keep keys, images and database exports private.

```sh
python3 -B "$base/2026-12-14-arm-trust/paired.py" \
    --baseline "$old" --candidate "$new" --emulator "$CP_UARM" \
    --e2 "$E2_SESSION" --tx "$TX_SESSION" --board tx \
    --repeats 4 --anchors 8 --port 24443 --output "$work/paired"
```

### Timed batches

Each offline Palm OS app contains both native images. It alternates
execution order, swaps the two resource slots on the second launch
and checks the results. Each study ran ten pairs per operation per
board at 100 MIPS. No other emulator was detected at launch. The CSVs
include the companion Tungsten E2 runs. The table below shows Palm TX
median microseconds per invocation, including native dispatch.

| Operation | Calls per batch | v0.1.17 | Round 5 | Faster / tied / slower pairs |
| --- | ---: | ---: | ---: | ---: |
| AES-128-GCM, uncached 37-byte seal | 4,096 | 98.88 | 95.21 | 9 / 1 / 0 |
| ChaCha20-Poly1305, 37-byte seal | 8,192 | 34.18 | 33.57 | 5 / 4 / 1 |
| HMAC-SHA256 control | 4,096 | 84.23 | 85.45 | 3 / 2 / 5 |
| P-256 key generation | 128 | 5,351.56 | 5,429.69 | 8 / 0 / 2 |
| P-256 key generation, repeat | 128 | 3,789.06 | 3,671.88 | 6 / 3 / 1 |
| P-256 fixed affine | 128 | 5,742.19 | 5,390.62 | 8 / 1 / 1 |
| P-256 fixed affine, repeat | 128 | 3,671.88 | 3,593.75 | 5 / 4 / 1 |

The [record test](records/paired-summary.csv) showed 3.70% less time
for uncached AES and 1.79% less for ChaCha. The unchanged HMAC-SHA256
control rose 1.45%. In the [first P-256 test](points/paired-summary.csv)
key generation improved in eight pairs but its overall median rose
1.46%. In the [repeat](points-repeat/paired-summary.csv) the median
fell 3.09%. Across both studies, the median of the 20 individual
percentage savings was 2.29% for key generation and 1.85% for fixed
affine multiplication. The large variation between launches limits
the precision of the timing comparison.

```sh
python3 -B "$base/2026-12-11-arm-clear/paired.py" "$work/records" "$old" "$new"
for run in points points-repeat; do
    python3 -B "$base/2026-12-11-arm-p256-comb/paired.py" "$work/$run" "$old" "$new"
done
```

Append `--mode check` to verify the saved runs. Each directory includes
the batch observations, summary and checksums of the inputs and outputs.

### Additional TX regression checks

With 32 trust anchors the round-five Full ARM library completed the
standard ChaCha20-Poly1305 regression run, including hostname and
bad-CA rejection, trust reuse, purge, cancellation, slot isolation
and TLS 1.2 full and resumed connections. The separate AES-256-GCM
run completed the guest checks. The standard server-log validator
accepts only AES-128-GCM and ChaCha20-Poly1305 for TLS 1.3. For AES-256
we checked the guest profiles and server records separately. Both runs
had 20 full and ten resumed TLS 1.3 probes, one ClientHello per probe
and a full and resumed TLS 1.2 exchange. These profiling runs are
excluded from the timing tables.
