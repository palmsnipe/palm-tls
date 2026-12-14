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

## 3. AES-GCM nonce reuse and authentication tags

The tag mask and payload counters within one record share the first
three words after the initial round key XOR. Keep those words until CTR
starts. Reuse the stream workspace for the GHASH length block, then
process aligned full tags as words. Short and unaligned tags still use
byte accesses. Opening a record compares the entire tag before decrypting.

For a [37-byte AES-128 record](gcm.csv) with aligned in-place data, a
warm key cache and five bytes of AAD, sealing fell from 6,255 to 6,032
instructions and opening from 6,302 to 6,044. The setup command stayed
unchanged. Record stack use dropped from 296 to 280 bytes. Savings for
[16 KiB records](gcm-bulk.csv) were about 0.1%. The image grew by 16 bytes.

```sh
python3 "$base/2026-12-14-arm/count-gcm.py" "$before" "$after"
python3 "$base/2026-12-11-arm-clear/count-operations.py" "$before" "$after"
```

### Rounds 2 and 3 on Palm OS

We compared round 1 with round 3 offline under cp-uarm at 100 MIPS on
the Tungsten E2 (PXA255) and Palm TX (PXA270). Each board ran ten pairs
per operation, alternating order and swapping resource slots halfway.
The [medians](records/paired-summary.csv) include native dispatch. Each
batch on the 100 Hz timer contained 4,096 invocations for HMAC and GCM,
and 8,192 for the unchanged ChaCha control.

| Operation | E2 µs before → after | TX µs before → after |
| --- | ---: | ---: |
| HMAC-SHA256, 32-byte key and message | 87.89 → 85.45 | 87.89 → 85.45 |
| Uncached AES-128-GCM seal, 37 bytes | 92.77 → 91.55 | 100.10 → 95.22 |
| ChaCha20-Poly1305 seal, 37 bytes | 34.18 → 33.57 | 34.18 → 34.18 |

The E2 GCM timing difference was smaller in percentage terms than
the control variation. See [samples](records/paired-samples.csv) and
[verification hashes](records/paired-checks.json). For offline tests set
`CP_UARM`, `E2_SESSION` and `TX_SESSION` to private local files. Use a
fresh private work directory for each study.

```sh
timing=$base/2026-12-11-arm-clear/paired.py
python3 "$timing" "$work" "$round1/PalmTLSArm.prc" "$b/PalmTLSArm.prc"
python3 "$timing" "$work" "$round1/PalmTLSArm.prc" "$b/PalmTLSArm.prc" --mode check
```

## 4. P-256 field operations

Group stores in the squaring carry chain and reuse a zero register for
the final multiply-accumulate. Addition, subtraction and the three-halves
step in point doubling now load the second operand in groups of three,
three and two words. No additional operand reads are required.

[Counts](p256-count.csv) fell by five instructions per square. A batch
of 128 fell from 29,834 to 29,194. General affine multiplication fell
from 989,191 to 979,080 and valid ECDSA verification from 974,339 to
966,071. The image shrank by 48 bytes. [Stack depths](p256-stack.csv)
were unchanged. Field and private-scalar traces passed on both PXA
models. [Key generation](p256/keygen.csv) and [window checks](p256/windows.csv)
also passed on TI925T.

The [paired general multiplication timings](p256/paired-summary.csv)
fell 0.6% on E2 and tied on TX. The unchanged order control varied more
than this and [all four launches](p256/paired-checks.json) saw other
emulators running. The [samples](p256/paired-samples.csv) do not establish
a wall-clock speedup.

```sh
probe=$base/2026-12-08-arm-p256/count-p256.py
python3 "$probe" "$before" "$after"
python3 "$probe" "$before" "$after" --stack
python3 "$probe" "$before" "$after" --traces
python3 "$base/2026-12-11-arm-p256-window/check-windows.py" "$after" "$b/armlet.o"
python3 "$base/2026-12-11-arm-p256-keygen/trace-keygen.py" "$after"
timing=$base/2026-12-11-arm-p256-public-inverse/paired.py
python3 "$timing" "$work" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc"
python3 "$timing" "$work" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc" --mode check
```

## 5. Ed25519 field multiplication and squaring

Accumulate products by the sum of their limb indices. Only the nine high
columns need the factor of 19, applied once to each 64-bit sum. Squares
compute off-diagonal terms once, double their sum and add any diagonal
term separately. The ARM path adds the multiplier bias once per input
limb and cancels it with a two-word subtraction after each SMLAL. This
keeps the multiplier operand full-width on early-terminating cores.

The [instruction and stack probe](ed25519.csv) also checks that all
returned limbs exactly match the previous build. The independent
integer oracle tests 697 cases, including all 100 pairs of isolated
limbs, signed inputs, a loose limb and output bounds. Instruction and
data-address traces matched for the tested inputs at each operation.
The reserved stack stayed at 424 bytes and the image shrank by 56 bytes.

| Field operation | Instructions | Median E2 µs | Median TX µs |
| --- | ---: | ---: | ---: |
| Multiply | 5,524 → 2,417 | 58.59 → 26.86 | 58.59 → 28.08 |
| Square | 3,364 → 1,821 | 37.84 → 21.97 | 36.62 → 21.97 |
| Twice the square | 3,475 → 1,932 | 37.84 → 23.19 | 38.45 → 23.19 |

Each [timed batch](ed25519/paired-samples.csv) ran 8,192 calls with the
same emulator configuration and alternation as the records study. The
guest checked all ten result limbs and both input arrays. All ten pairs
for each operation improved on both boards. The first E2 launch saw
one other emulator. See [medians](ed25519/paired-summary.csv) and
[verification hashes](ed25519/paired-checks.json).

```sh
python3 "$study/ed25519.py" "$before" "$after"
python3 "$study/ed25519.py" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc" --work "$work"
python3 "$study/ed25519.py" "$a/PalmTLSArm.prc" "$b/PalmTLSArm.prc" --work "$work" --check
```

## Combined verification

Comparing rounds 0 and 5 directly reproduced the instruction counts
for all five workloads. Each ARM package grew by 128 bytes overall,
with the native image going from 55,332 to 55,460 bytes. The timing
studies cover individual operations. They do not measure complete TLS
handshakes or physical devices.
