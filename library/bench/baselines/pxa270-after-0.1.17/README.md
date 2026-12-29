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
