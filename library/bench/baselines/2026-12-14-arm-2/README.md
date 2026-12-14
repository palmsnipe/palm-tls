# Second ARM series after 0.1.16

Round 0 is `bb498d3`, the last build of the [first series](../2026-12-14-arm/).
Each measurement compares a build with its immediate parent. The
[image manifest](images.csv) lists the native SHA-256 digests and sizes of
all seven packages. Only resource `armc:1` changed in the four ARM profiles.
All three 68K profiles retained identical resources.

Each round ran `make check` and the extracted-image crypto oracle on TI925T,
PXA255 and PXA270. Instruction counts are per native invocation unless
specified otherwise. They agree between the two PXA models. They measure
emulated ARM instructions, not hardware cycles or full handshake latency.

Run from the repository root with the project toolchain, Node and
Unicorn environment on PATH. These builds used Apple Clang 21 targeting
ARMv4T and Unicorn 2.1.4. At each revision run `make -C library profiles`,
then save the PRCs, `armlet.o`, `armc0001.bin` and `arm/library-tls13.elf`
from `library/build/palm` side by side in a fresh directory. Set `a` and
`b` to the previous and current directories, respectively.

```sh
base=library/bench/baselines
study=$base/2026-12-14-arm-2
before=$a/armc0001.bin
after=$b/armc0001.bin
```

## 1. PEM certificate decoding

The decoder checks up to four quartets at once. Invalid digits leave
bits above bit 23 set, so a single check covers the four results. If a
later quartet is irregular, only the first valid one is emitted before
retrying. The fallback still sees the original padding or line break.

The [linked PemToDer probe](pem.csv) decoded 32 P-256 trust anchors
(18,300 PEM bytes, 12,203 DER bytes). The ARM Base64 work fell from
196,077 to 134,270 instructions (31.5%). Including the footer scan,
native work fell from 250,241 to 188,434 (24.7%). The 56,525 guest
instructions and the disabled-ARM control were unchanged. The image
grew by 360 bytes. The oracle now exercises malformed input at every
batch position with capacities just below, at and above 12 bytes.

```sh
# Use a private 32-anchor fixture, or create one with Python 3.12.
python3 "$base/2026-12-11-arm-pem/trust.py" "$work" prepare "$a/PalmTLSArm.prc"
python3 "$study/count-pem.py" "$a" "$b" "$work/fixture/trust.pem" "$(command -v m68k-none-elf-nm)"
```

Regenerated certificates can vary in length. The CSV includes the public
bundle hashes and exact byte counts. The probe checks the DER bytes,
allocation cleanup, bounds, malformed certificates and scanner fallback.

## 2. SHA-256 and HMAC-SHA256

Keeping the last two schedule words and the next oldest word in registers
removes two loads from each of the 48 expansion rounds. A post-indexed
byte load also advances the pointer on misaligned input. Each aligned
compression saves 96 instructions and each misaligned one saves 112.

[Selected counts and stack depths](sha256.csv) include eight aligned
blocks at 15,777 → 15,009 instructions and a 32-byte key and message HMAC
at 8,416 → 8,032. The image shrank by 144 bytes and all 2,016 stack
comparisons matched. Each of three CPU models passed 504 SHA-256 lengths.
All 62,400 HMAC comparisons passed across the two PXA models, four request
offsets, 65 key lengths and 120 message lengths.

```sh
sha=$base/2026-12-08-arm-sha256
python3 "$sha/check-sha256.py" "$after" "$b/armlet.o"
python3 "$sha/count-sha256.py" "$before" "$after"
python3 "$sha/count-sha256.py" "$before" "$after" --stack
python3 "$sha/count-sha256.py" "$before" "$after" --all-hmac
```
