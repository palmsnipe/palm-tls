# PalmTLS performance review

## OS 5 architecture measurements after `50b0b0c`

On the Palm TX model, cold TLS 1.3 engine relocation took six native
calls, down from 26. A dedicated ARM TLS 1.3 client took three network
calls for a full handshake against the local test server, down from
14. An eight-root context, ticket and parsed cache sharing a 4,560-byte
trust bundle saved 9,116 bytes of retained payload. Receive buffering
uses up to 2,056 extra bytes per opening session.

The five paired rounds covered 600 TLS 1.3 opens. The mean changes
were smaller than one 10 ms guest clock tick. The timing evidence
does not establish a reliable speedup on a physical PXA270.
[Per-round results, controls and reproduction](bench/baselines/pxa270-architecture-50b0b0c/)

## Five further ARM optimizations on the PXA270 after `4008d68`

The largest instruction saving was in date checks for 32 cached
trust anchors (21.0%). A complete import of those roots used 0.8%
fewer native instructions. P-256 peer multiplication used 1.14%
fewer, RSA-2048 public verification 1.85% fewer and cached AES-128-GCM
sealing at 16 KiB 2.02% fewer. Short HMAC calls saved 76 instructions
for SHA-256 and 185 for SHA-384. The ARM profiles grew by 232 bytes.

Across 240 TLS 1.3 opens on the Palm TX emulator, cold means went
from 138.5 to 137 ms, warm full means held at 65 ms and resumed means
went from 43.5 to 43.25 ms. The guest clock advances in 10 ms steps.
All three medians and 90th percentiles stayed the same, so the run
does not establish a reliable improvement in handshake latency.
[Per-round counts, samples and reproduction](bench/baselines/pxa270-after-4008d68/)

## Five ARM optimizations after 0.1.17 on the PXA270

On the Palm TX emulator, mean cold TLS 1.3 opens fell from 142 to
136.25 ms, warm full opens from 68 to 64.5 ms and resumed opens from
46.5 to 43.5 ms. Both versions used local builds and the same eight
roots per issuer fixture. Each mean covers 40 opens with AES-256-GCM
at 100 MIPS. Six of eight cold launch pairs improved. The changes in
the means are smaller than the 10 ms guest clock tick.

Native instruction counts fell 20.3% for decoding 32 LF-delimited PEM
roots, 15.6% for AES-256 key preparation, 5.8% for four SHA-384 blocks,
2.3% for sealing a 37-byte ChaCha20-Poly1305 record and 2.1% for P-256
key generation. The four ARM profiles grew by 608 bytes each.
[Per-round measurements, samples and reproduction](bench/baselines/pxa270-after-0.1.17/)

## ARM release comparison from 0.1.16 to 0.1.17

With eight trust anchors and AES-256-GCM, mean cold TLS 1.3 open
time fell from 139.3 to 125.0 ms on the PXA255 emulator (10.29%)
and from 145.3 to 132.7 ms on the PXA270 (8.72%). All 12 matched
launch pairs improved across the two boards and two issuer types.

Warm full opens took 4 ms less on the PXA255 and 1 ms less on the
PXA270. Resumed means fell by 2 ms on the PXA255 and rose by 1.7 ms
on the PXA270. Each mean covers 30 opens on a 10 ms guest clock.
The Full ARM library grew by 6,800 bytes.
[Release samples and test conditions](bench/baselines/2026-12-14-release-0.1.17/)

## ARM trust-anchor validity checks after 9f94774

The dedicated ARM TLS 1.3 engine now checks anchor dates during its
native certificate scan. When a new context reuses parsed trust, one
native call checks all cached dates against the current clock before
signer cloning. Peer certificates retain the existing date checks.

With 32 P-256 anchors, mean full handshake time for a new context
using parsed trust fell from 85 to 77 ms on the PXA255 emulator
(9.41%) and from 88 to 79 ms on the PXA270 (10.23%). Mean cold
engine load plus handshake fell from 194 to 185.5 ms (4.38%) and
196.5 to 190.5 ms (3.05%), respectively.

With eight common-name-only anchors, mean cold opens fell by just
0.75 ms on the PXA255 and 4.75 ms on the PXA270. Both medians held
at 130 ms. Reusing a configured context skips both trust paths.
The clock advances in 10 ms ticks and the shared ARM image grew by
1,312 bytes.
[Full connections, cache timings and date checks](bench/baselines/2026-12-14-arm-native-trust/)

## ARM distinguished-name parsing after ece9f4c

Scanning an X.509 name in the same ARM call as its SHA-256 hash
helped most when each name had several attributes. With country,
organization and common name on eight P-256 roots and the leaf,
mean cold TLS 1.3 opens fell from 130.5 to 123.0 ms on the PXA255
emulator (5.75%) and from 134.5 to 129.5 ms on the PXA270 (3.72%).
All eight matched launch pairs improved. With 32 single-attribute
roots, mean engine load plus handshake fell 1.99% and 4.40%.

Results were mixed for the standard eight roots with only common
names. Cold means fell 1.37% on the PXA255 and rose 1.13% on the
PXA270. Cold medians stayed at 130 ms. Warm opens and the resumed
control both slowed. The 10 ms guest clock and variation in the
control make small changes hard to interpret. The ARM image grew
by 992 bytes.
[Full results, parser comparisons and reproduction](bench/baselines/2026-12-14-arm-dn/)

## ARM X.509 extension decoding after 029bf59

Batching the X.509 extension list in one ARM call reduced mean cold
TLS 1.3 open time in all 16 matched launch pairs. With eight roots,
the Full ARM library went from 131.75 to 127.25 ms on the Tungsten E2
emulator (3.42%) and 138.25 to 131.50 ms on the Palm TX (4.88%).
Both P-256 and RSA-2048 issuer configurations improved on each board.

With 32 roots, mean engine load plus handshake fell from 217.5 to
201.5 ms on E2 (7.36%) and 220.0 to 202.5 ms on TX (7.95%). The
native image grew by 608 bytes and Full ARM by 1,136 bytes overall.

[Full connection results, extension tests and reproduction](bench/baselines/2026-12-14-arm-extensions/)

## ARM X.509 template scan after d007405

With eight trust anchors, the Full ARM library's mean cold TLS 1.3
open fell from 138.25 to 132.50 ms on the Tungsten E2 emulator (4.16%)
and from 145.00 to 142.00 ms on the Palm TX emulator (2.07%). The
comparison includes both P-256 and RSA-2048 issuers. The TX RSA subset
averaged 1 ms slower. Warm and resumed differences were small.

In a separate 32-root profile, moving the outer X.509 template walk
to ARM reduced trust setup by 17.0 ms on E2 and 17.5 ms on TX. Mean
engine load plus handshake fell from 234.5 to 215.5 ms on E2 and
235.5 to 221.0 ms on TX. Full ARM grew 1,868 bytes.

[Paired opens, issuer breakdown and linked parser checks](bench/baselines/2026-12-14-arm-trust/)

## ARM optimizations after bb498d3

Each row compares the ARM instructions for one workload with its preceding
build. Unicorn gave identical counts on PXA255 and PXA270.

| Workload | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| PEM decoding, 32 trust anchors including footer scans | 250,241 | 188,434 | 24.7% |
| SHA-256, eight aligned blocks | 15,777 | 15,009 | 4.9% |
| AES-128-GCM open, cached key, 37 bytes | 6,302 | 6,044 | 4.1% |
| P-256, 128 field squares | 29,834 | 29,194 | 2.1% |
| Ed25519 field multiplication | 5,524 | 2,417 | 56.2% |

Median Ed25519 field multiplication time fell from 58.59 to 26.86 µs on
the Tungsten E2 emulator and from 58.59 to 28.08 µs on the Palm TX.
P-256 timing was inconclusive. The five changes added 128 bytes to each
ARM profile and left 68K resources unchanged.

[Second ARM series and reproduction](bench/baselines/2026-12-14-arm-2/)

## First ARM optimizations after 0.1.16

Each row compares a native call with the preceding build. PXA255 and
PXA270 gave identical Unicorn instruction counts. Lower is better.

| ARM operation | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| ChaCha20-Poly1305 open, 63 bytes | 3,125 | 2,733 | 12.5% |
| SHA-384 or SHA-512, four blocks | 32,223 | 29,983 | 7.0% |
| AES-128-GCM key preparation | 3,210 | 2,964 | 7.7% |
| P-256 ECDSA verification, valid signature | 991,286 | 974,339 | 1.7% |
| RSA-2048 public exponentiation, 65537 | 567,840 | 524,684 | 7.6% |

A direct comparison of the first and last builds reproduced the counts
above. The ARM image grew by 800 bytes to 55,332 bytes. All 68K resources
were unchanged. On the E2 and TX emulators, 63-byte ChaCha20-Poly1305
opens took 9.1% less time in the first round. The P-256 timing variation
was too large to establish a speedup from the elapsed times alone.

[Measurements, package sizes and reproduction](bench/baselines/2026-12-14-arm/)

## PalmTLS 0.1.16 compared with 0.1.15

Median repeat full opens on the stock m515 emulator fell from 5,065
to 3,740 ms for TLS 1.2 with P-256 and from 3,195 to 3,095 ms for TLS 1.3
with X25519. With an RSA-2048 issuer, repeat TLS 1.3 opens on ARM
fell from 120 to 70 ms on the Tungsten E2 and from 120 to 60 ms on
the Palm TX. Both ARM emulators ran at 100 MIPS. Resumed opens fell
from 70 to 40 ms on both. All comparisons used AES-GCM and the
previously published Full libraries as the baseline.

[Release timings, samples and reproduction](https://github.com/palmsnipe/palm-tls/tree/v0.1.16/library/bench/baselines/2026-12-11-release-0.1.16)

## 68K P-256 shared-secret computation

Against `10395f1`, signed five-bit windows cut median P-256 agreement
from **1,970 to 1,770 ms** (10.2%) on the m515 emulator at stock speed.
Key generation stayed at 580 ms. The linked agreement fixture used
10.1% fewer instructions and 332 fewer stack bytes. The Full and Modern
68K packages grew by 64 bytes each and TLS 1.3 Only grew by 32 bytes.

| Full open | Cold median before → after | Repeat median before → after |
| --- | ---: | ---: |
| TLS 1.2 with P-256 | 6,520 → 6,330 ms | 3,945 → 3,745 ms |
| TLS 1.3 with P-256 after retry | 7,170 → 6,990 ms | 4,280 → 4,080 ms |
| TLS 1.3 with X25519 | 6,000 → 5,990 ms | 3,085 → 3,100 ms |

The X25519 ranges overlap for both states. The usual server comparison
reuses verified baseline samples from the exact same PRC. The P-256
retry and standalone agreement comparisons use fresh runs for both builds.

[Stock m515 results, agreement phases and reproduction](bench/baselines/2026-12-11-dragonball-p256-peer)

## 68K P-256 generator multiplication

On the Palm m515 emulator at stock speed, a signed seven-tooth comb
cut median P-256 public-key generation from **730 to 580 ms** (20.5%)
against `75d63a2`. Agreement stayed at 1,970 ms. The linked key
generation routine used 20.0% fewer instructions and 112 fewer stack
bytes. The Full and Modern 68K packages grew by 812 bytes each and
TLS 1.3 Only grew by 406 bytes.

| Full open | Baseline median | Candidate median | Time saved |
| --- | ---: | ---: | ---: |
| TLS 1.2, P-256, cold | 6,725 ms | 6,520 ms | 205 ms |
| TLS 1.2, P-256, repeat | 4,125 ms | 3,945 ms | 180 ms |
| TLS 1.3, X25519, cold | 6,055 ms | 6,000 ms | 55 ms |
| TLS 1.3, X25519, repeat | 3,140 ms | 3,085 ms | 55 ms |

Both protocols use the generator table for ECDSA verification. The
TLS 1.3 fixture uses X25519 for key exchange. The comparison reuses
archived open timings after matching the baseline library resources.

[Stock m515 samples, trace checks and reproduction](bench/baselines/2026-12-11-dragonball-p256-comb)

## ARM temporary buffer clearing

The shared ARMv4T loop clears 32 bytes with three store-multiple
instructions after aligning the destination. Against `2ecd0a7`,
37-byte ChaCha20-Poly1305 records took 6.65–12.02% fewer native
instructions across request alignments and directions. AES-128-GCM
saved 0.97–2.26% with a cached key and 7.48–8.30% on the uncached
fallback. At 16 KiB the saving was below 0.15% for either cipher.
All four ARM packages shrank by 608 bytes. The measured stack depths
and all 68K resources stayed the same.

Median time saved in 30 matched pairs per operation on cp-uarm
at 100 MIPS was as follows.

| Model | ChaCha20-Poly1305 seal, 37 B | Uncached AES-128-GCM seal, 37 B | HMAC-SHA256, 32 B |
| --- | ---: | ---: | ---: |
| Tungsten E2 / PXA255 | 5.12% | 6.43% | 2.70% |
| Palm TX / PXA270 | 3.24% | 7.95% | 2.63% |

The timer includes the Palm native call. Other emulators shared
the host and the Palm timer advances in 10 ms ticks. The first
E2 trial showed a 0.85% increase in median uncached AES time.
Across all trials, 137 of 180 matched pairs improved.
[Measurements and verification](bench/baselines/2026-12-11-arm-clear)

## ARM Poly1305 for ChaCha20-Poly1305

Against `7bcddf2`, the ARM loop keeps the accumulator in registers
and uses aligned word loads for the middle of unaligned blocks.
Sealing or opening an aligned 16 KiB record took 7.31% fewer ARM
instructions. On cp-uarm at 100 MIPS, both models also transferred
data faster over TLS 1.3.

| Model | Seal time saved | Open time saved | TLS upload gain | TLS download gain |
| --- | ---: | ---: | ---: | ---: |
| Tungsten E2 / PXA255 | 12.05% | 11.22% | 2.33% | 2.78% |
| Palm TX / PXA270 | 12.73% | 6.74% | 2.15% | 1.82% |

Record times are medians from paired 16 KiB tests. TLS throughput uses median
2 MiB transfer times from the reverse-order pass, when no other
cp-uarm process was detected. Other emulators overlapped the first
pass, which showed larger TX gains. Pooling both passes by total
bytes and time gave upload and download gains of 3.48% and 2.43%
on E2 and 8.47% and 4.66% on TX. Host load and 10 ms ticks limit
timing precision. Native stack use fell from 432 to 408 bytes in
the stack probe. Each ARM package shrank by 160 bytes and all 68K
resources were unchanged.
[Poly1305 measurements and checks](bench/baselines/2026-12-11-arm-poly1305)

## ARM public P-256 inversion

Against `2ded77b`, preparing the ECDSA verification scalars took
49.56% less time on the emulated Tungsten E2 and 50.35% less on the
emulated Palm TX. The point check still dominates verification.
Together the two ARM calls used 2.18% fewer instructions for the
sample signature. Multiplying a peer point and mapping the result
took 5.37% less time on the E2 and 3.26% less on the TX.

Mean TLS 1.3 open time across both boards fell from 87.58 to 86.42 ms.
The median stayed at 70 ms. The 10 ms guest tick and shared host limit
the precision of this comparison. Each ARM package shrank by 360 bytes.
All 68K resources matched the previous build.
[Public inversion measurements and checks](bench/baselines/2026-12-11-arm-p256-public-inverse)

## ARM P-256 generator multiplication

Against `9354b96`, a signed six-tooth comb cut median P-256 key generation
time from 4.336 to 3.555 ms on the emulated Tungsten E2 (18.02%) and
from 5.078 to 4.141 ms on the emulated Palm TX (18.46%). Each call
starts with a supplied 40-byte draw and returns the scalar and public
point. Native stack use fell by 104 bytes. Each ARM package grew by
1,600 bytes. All 68K package resources stayed identical.

Across both boards and four certificate chains, mean cold TLS 1.3 opens
fell from 152 to 150 ms. Cold, warm and resumed medians held at 150, 70
and 40 ms respectively. The 10 ms guest clock limits the precision of
individual handshake measurements.
[Paired measurements, table sizes and TLS runs](bench/baselines/2026-12-11-arm-p256-comb)

## ARM RSA signature verification

Compared with `7d13372`, direct Montgomery conversion reduced median
time per public RSA-65537 operation by 28.33–29.73% on the PXA255 and
PXA270 emulators. The new ARMlet was faster in all 60 paired batches
across 2048, 3072 and 4096 bits. Peak native stack use fell by 16 bytes.
Each ARM package grew by 176 bytes. All 68K resources stayed identical.

With an RSA-4096 issuer and P-256 server, mean cold TLS 1.3 opens
fell from 176.00 to 164.67 ms on the Tungsten E2 and from 183.33 to
167.33 ms on the Palm TX. The baseline had more emulator contention.
Warm medians held at 70 ms for every chain.
[Paired RSA timings, TLS opens and arithmetic checks](bench/baselines/2026-12-11-arm-rsa-conversion)

## ARM TLS 1.3 AES-GCM key setup

The ARMlet now expands the key once for both the native record cache
and wolfSSL. In paired cp-uarm tests, installing a key and encrypting
the first 16-byte record took 70.81% less time for AES-128 and 74.55%
less for AES-256 on the PXA255. The PXA270 saved 71.43% and 74.43%.
Cached records still use one native call. The change moves the
759-byte allocation per key to setup and adds one native call per key.

Against `61f2c10`, mean warm TLS 1.3 opens with AES-256-GCM and
SHA-384 fell from 74.00 to 70.33 ms on E2 and from 72.00 to 68.67 ms
on TX. Mean resumed opens fell from 48.00 to 44.33 ms and from 47.50
to 45.67 ms respectively. The differences are smaller than a 10 ms
guest tick. Earlier runs on the shared host varied substantially.
The Full and Modern ARM packages grew by 1,300 bytes each, including
a fix to match the wolfSSL AES context layout in the offline self-test.
[Paired tests, connection timings and instruction counts](bench/baselines/2026-12-11-arm-aes-keys)

## ARM engine relocation and session dispatch

Against `757f739`, mean cold TLS 1.3 open time fell from 168.17 to
158.83 ms on the PXA255 emulator (5.55%) and from 172.67 to 163.67 ms
on the PXA270 (5.21%). Engine loading took 28.80% and 25.35% less
time. Warm and resumed medians stayed at 70 and 50 ms on both boards.

For clients reading a 2,048-byte reply one byte at a time, the median
read loop fell from 1,700 to 220 ms on both models. This workload
emphasizes API call overhead. Each ARM package grew by 1,062 bytes.
Measured resident stack usage rose by 150 bytes during a cold load and
fell by 100 bytes for a read or write. Standalone 68K resources stayed
byte-identical.
[Connection timings, small reads and loader checks](bench/baselines/2026-12-11-arm-relocate)

## ARM TLS 1.3 transcript hashes and key derivation

Compared with `21e335b`, mean resumed opens with AES-256-GCM and
SHA-384 fell from 57.17 to 49.00 ms on the PXA255 emulator (14.29%)
and from 56.67 to 48.67 ms on the PXA270 (14.12%). Mean warm full
opens improved by 7.76% and 6.32%, and cold full opens by 3.35%
and 3.63%. For a 301-byte transcript, Finished now takes two native
calls, down from five. Peak temporary heap for this calculation fell
from 542 bytes to zero. Full ARM grew 1,352 bytes. The native image,
Browser resources and standalone 68K resources stayed byte-identical.
[Connection timings, linked operations and fallback checks](bench/baselines/2026-12-11-arm-transcript)

## ARM X.509 certificate decoding

Compared with `d893a61`, mean cold TLS 1.3 opens with eight trust
anchors fell from 184.00 to 174.00 ms on the PXA255 emulator (5.43%)
and 188.50 to 179.17 ms on the PXA270 (4.95%). All four chains
improved on both boards. Pooled warm and resumed medians held at 80
and 60 ms. With 32 P-256 roots, certificate decoding took 21.3% less
time on the PXA255 and 22.9% less on the PXA270. Trust setup fell by
31 ms on each board. Full ARM grew 584 bytes. The native ARM image
and standalone 68K resources stayed byte-identical.
[Timings, instruction counts and parser checks](bench/baselines/2026-12-11-arm-x509)

## ARM trust anchor import

Compared with `3c9f771`, moving the PEM footer scan to ARM and speeding
up public Base64 decoding cut mean cold TLS 1.3 open time with eight
trust anchors from 194.50 to 184.00 ms on the PXA255 emulator (5.4%)
and 198.33 to 188.50 ms on the PXA270 (5.0%). All four certificate
chains improved on both boards. Pooled warm and resumed medians held
at 80 and 60 ms. With 32 roots, mean trust setup alone fell from
203 to 171 ms and 207.5 to 173.5 ms respectively. Full ARM grew
484 bytes. Standalone 68K package resources stayed unchanged.
[TLS timings, trust profiles and PEM checks](bench/baselines/2026-12-11-arm-pem)

## ARM P-256 key agreement with signed windows

Compared with `25ed848`, the mapped P-256 general-point multiply
used 6.16% fewer native instructions. Peak stack use fell from
2,744 to 2,264 bytes. With both images in the same emulator session,
median time per call fell from 11.37 to 10.70 ms on the PXA255 and
13.13 to 12.30 ms on the PXA270. The candidate was faster in all
20 paired batches. Across 720 TLS 1.3 opens, 20 of 24 medians held
steady, two improved and two slowed by one 10 ms tick. The ARM image
grew 248 bytes and fixed-base multiplication used 16 more stack bytes.
[Paired measurements, TLS timings and signed-digit tests](bench/baselines/2026-12-11-arm-p256-window)

## ARM certificate processing with an empty trusted-peer table

Against `96ebf87`, skipping the preliminary exact-peer lookup when
the server sends only its leaf certificate and the peer table is empty
cut mean warm full TLS 1.3 open time by 9.4% on the PXA255 emulator
and 10.5% on the PXA270. The warm median fell from 90 to 80 ms on
both boards for all four issuer and server key combinations. Mean cold
opens improved by 3.7% and 2.9% respectively. Resumed medians stayed
at 60 ms. Full ARM grew by 256 bytes.
[Timings, certificate profiles and trust checks](bench/baselines/2026-12-11-arm-peer-lookup)

## Single-call P-256 key generation on ARM

Compared with `8985c4e`, generating a fresh key pair in one ARM call
reduced mean TLS 1.3 open time on the PXA255 and PXA270 emulators.
Cold full opens took 6.0–7.0% less time and warm full opens took
11.1–12.0% less. Resumptions still generate a key share, so they
benefited most, falling from about 69 to 58 ms on both boards (16.5%).
The linked TLS 1.3 key generator needed no temporary heap for a
full-width sample, down from a peak of 12,528 bytes. The Full ARM
library grew 2,104 bytes.
[Timings, paired checks and key generation probes](bench/baselines/2026-12-11-arm-p256-keygen)

## ARM RSA public-key squaring

Dedicated squaring reduced the ARM instruction count for a public
RSA-65537 operation by 17.1% at 2048 bits, 18.7% at 3072 bits and
19.6% at 4096 bits compared with `c34de3a`. Peak stack use stayed
unchanged. With an RSA-4096 issuer and a P-256 server, the median
cold TLS 1.3 handshake fell from 210 to 200 ms on both XScale emulators.
Including engine loading, the median open fell from 250 to 240 ms on
the Palm TX and stayed at 240 ms on the Tungsten E2. Each ARM package
grew by 176 bytes.
[ARM counts, timing controls and full TLS results](bench/baselines/2026-12-11-arm-rsa-square)

## ARM TLS 1.3 repeat handshakes with RSA issuers

Compared with `1e0c1ff`, the median repeat full open with a P-256
server key fell from 120 to 100 ms with an RSA-2048 issuer and from
150 to 100 ms with an RSA-4096 issuer on both the Tungsten E2 (PXA255)
and Palm TX (PXA270) emulators. The larger issuer had five samples per
build and board. The client reuses a successful certificate signature
check and still verifies the live handshake signature. Cold and resumed
medians stayed unchanged across all four chains. Full ARM grew by 56 bytes.
[Timings, signature profiles and verification controls](bench/baselines/2026-12-11-arm-rsa-cert-cache)

## 68K P-256 verification scalars

On the stock-speed m515 emulator, fixed-width order arithmetic and fewer
temporary points reduced median cold opens from 6,850 to 6,725 ms for
TLS 1.2 and from 6,175 to 6,055 ms for TLS 1.3 compared with `c761be3`.
Repeat opens saved 50 and 40 ms, respectively. Peak live heap requests
for the linked signature verification fixture fell from 12,240 to 5,320
bytes. The Full 68K package grew by 1,180 bytes.
[Guest samples, heap measurements and reproduction](bench/baselines/2026-12-11-dragonball-p256-order)

## 68K TLS 1.2 repeat handshakes

On the stock-speed m515 emulator, the median repeat full TLS 1.2 open
fell from 5,075 ms with the published v0.1.15 library to 4,175 ms
(**900 ms saved, 17.7%**). Cold opens stayed at 6,850 ms. A fresh
trust store still has to authorize the issuer before the client can
reuse an identical ECDSA/SHA-256 certificate signature check. Each
full handshake verifies the server's live signature. The Full and
Modern 68K packages grew by 750 bytes with the same local toolchain.
[Timings, verification controls and reproduction](bench/baselines/2026-12-10-dragonball-tls12-signatures)

## PalmTLS 0.1.15 compared with 0.1.14

On the stock-speed m515 emulator, median repeat full handshakes fell
from 5,575 to 5,070 ms for TLS 1.2 and from 3,640 to 3,190 ms for TLS 1.3.
On the Tungsten E2 and Palm TX emulators at 100 MIPS, repeat full TLS 1.3
handshakes with AES-256-GCM and a P-256 server key fell from 510 to
120 ms with an RSA-2048 issuer and from 160 to 100 ms with a P-256 issuer.
Resumed handshakes fell from 130 to 70 ms with either chain.
[Release timings, samples and reproduction](https://github.com/palmsnipe/palm-tls/tree/v0.1.15/library/bench/baselines/2026-12-10-release-0.1.15)

## 68K P-256 signature verification

Reusing squares in public point operations and accumulating products in
68000 registers cut the median cold TLS 1.3 signature phase from 3,585
to 3,400 ms on the stock-speed m515 emulator. Compared with `87eb7be`,
cold opens fell by 180 ms for both TLS 1.3 and TLS 1.2. Repeat opens
fell from 3,230 to 3,175 ms for TLS 1.3 and from 5,130 to 5,050 ms for
TLS 1.2. The Full 68K library grew by 32 bytes.
[Point timings, handshake samples and linked profiles](bench/baselines/2026-12-10-dragonball-p256-verification)

## 68K X25519 shared-secret computation

Compared with `d5a5202` on the stock-speed m515 emulator, median X25519
agreement fell from 1,560 to 1,450 ms in the standalone app and from
1,560 to 1,460 ms in full TLS 1.3 handshakes. Median repeat opens fell
from 3,360 to 3,230 ms for TLS 1.3. The faster private multiplier also
benefits P-256, bringing TLS 1.2 repeat opens from 5,335 to 5,130 ms.
The Full 68K PRC shrank by 328 bytes and peak X25519 agreement stack
fell by 16 bytes on the linked fixture.
[Timings, linked arithmetic checks and reproduction](bench/baselines/2026-12-10-dragonball-x25519-ladder)

## AES-GCM and private P-256 on 68K

Against `b44b157`, the stock-speed m515 emulator encrypted 1 KiB AES-128-GCM
records at 15.00 KiB/s, up from 2.48 KiB/s. Authenticated decryption rose
from 2.38 to 12.00 KiB/s. P-256 key generation fell from 870 to 780 ms
and agreement from 2,230 to 2,120 ms. Median repeat full handshakes fell
from 5.560 to 5.335 s for TLS 1.2 with P-256 and from 3.630 to 3.360 s
for TLS 1.3 with X25519. The Full 68K PRC grew by 564 bytes.
[Record throughput, handshake timings and reproduction](bench/baselines/2026-12-10-dragonball-ghash-p256)

## Single-call P-256 key agreement on ARM devices

Compared with `c7372a1`, the profiled TLS 1.3 key-agreement phase fell
from 21.3 to 14.7 ms on the emulated Tungsten E2 and from 21.7 to 14.7 ms
on the Palm TX. In separate unprofiled tests, mean warm opens fell from
122.8 to 118.0 ms and from 124.2 to 118.2 ms respectively. Each open
mean covers 50 observations at 100 MIPS with a 10 ms guest clock tick.
Mapping the point in the same ARM call saves 6,266 temporary heap bytes
in TLS 1.3 and 3,194 in TLS 1.2. The Full ARM PRC grew by 940 bytes.
[Timings, linked code checks and reproduction](bench/baselines/2026-12-10-arm-agreement)

## Binary integer export on ARM devices

Compared with `fe8e778`, direct export of P-256 coordinates and shared
secrets removed a 1,044-byte temporary allocation per export in TLS 1.3.
Mean warm opens fell from 131.6 to 122.8 ms on the emulated Tungsten E2
and from 131.2 to 124.2 ms on the Palm TX. Each mean covers 50 opens
across four certificate chains. The Palm clock ticks every 10 ms, so
individual measurements overlap. The Full ARM PRC grew by 344 bytes.
[Handshake timings, memory and instruction counts](bench/baselines/2026-12-10-arm-export)

## Binary integer import on ARM devices

Compared with `01f901d`, reading two bytes per 16-bit digit cut median
warm TLS 1.3 opens from 270 to 130 ms with an RSA-2048 issuer and a P-256
server key on both the emulated Tungsten E2 and Palm TX. With RSA-2048
for both keys, warm opens fell from 390 to 140 ms. The smaller RSA-4096
issuer sample fell from 630 to 160 ms and the P-256-only control from
130 to 110 ms. The Full ARM PRC grew by 240 bytes. The native ARM image
and all resources in the 68K-only libraries stayed byte-for-byte identical.
[Handshake results, linked instruction counts and reproduction](bench/baselines/2026-12-10-arm-import)

## ARM RSA public exponentiation

Compared with `cd17458`, a warm TLS 1.3 handshake with an RSA-2048 issuer
and a P-256 server key fell from 480 to 270 ms on both the emulated
Tungsten E2 and Palm TX. With an RSA-2048 server key, the client also
verifies an RSA-PSS handshake signature. Warm opens fell from 810 to
390 ms. A smaller RSA-4096 issuer sample fell from 1,380 to 630 ms.
All resumed medians stayed at 100 ms. The Full ARM PRC grew by 1,728 bytes.
[Cold and warm results, native costs and reproduction](bench/baselines/2026-12-10-arm-rsa65537)

## ARM integer multiplication and RSA verification

Compared with `bbddc3c`, a 2048-bit generic multiplication took 76.9%
less time on the Tungsten E2 and 75.5% less on the Palm TX. In TLS 1.3
with an RSA-2048 issuer and P-256 server key, median cold opens fell from
590 to 570 ms and warm opens from 500 to 480 ms on both emulated boards.
With an RSA-2048 server key, warm opens fell from 850 to 810 ms in a
smaller sample. Resumption showed no consistent improvement.
The native image grew by 88 bytes. Stack use now depends on operand size.
[Arithmetic and TLS timings, stack use and reproduction](bench/baselines/2026-12-10-arm-rsa)

## ARM SHA-384 and SHA-512 compression

Compared with `a7139e3`, the new ARMv4T loop reduced median time for
four SHA-512 blocks from 449 to 332 µs on the Tungsten E2 (PXA255) and
from 488 to 332 µs on the Palm TX (PXA270) in CloudpilotEmu at 100 MIPS.
HMAC-SHA384 used 25.0–25.6% fewer native instructions and its peak stack
reservation fell from 936 to 720 bytes. The ARM image shrank by 6,496 bytes.
Mean AES-256-GCM TLS 1.3 open times fell by 2.0–5.3 ms. Five of the six
medians stayed unchanged at the Palm clock's 10 ms resolution.
[Timings, native measurements and reproduction](bench/baselines/2026-12-10-arm-sha512)

## ARM TLS 1.3 key derivation with SHA-384

With AES-256-GCM and P-256, median session open time fell from 260 to
240 ms cold, 150 to 130 ms warm and 130 to 100 ms resumed against
published v0.1.14. Both the Tungsten E2 (PXA255) and Palm TX (PXA270)
gave these medians in CloudpilotEmu at 100 MIPS. Each short HKDF-SHA384
operation now makes one native call. ChaCha20-Poly1305/SHA-256 control
means differed by at most 2 ms.
[Full measurements, native costs and reproduction](bench/baselines/2026-12-10-arm-hkdf-sha384)

## 0.1.14 compared with published 0.1.13

On the stock-speed m515 emulator, median repeat full handshake time fell
from 13.865 s to 5.580 s (59.8%) for TLS 1.2 with P-256 and from
4.000 s to 3.635 s (9.1%) for TLS 1.3 with X25519. Each connection
used fresh ephemeral keys and verified the server identity.
[Cold and repeat timings, individual samples and build details](bench/baselines/2026-12-10-release-0.1.14)

## 68K P-256 signer tables

Retaining the two most recently verified P-256 public keys cut the median
repeat full TLS 1.2 handshake on the stock-speed m515 emulator from
7.290 s to 5.550 s (23.9%) against `51d4765`. The fixture used an ECDSA
issuer and server. A TLS 1.3 connection to a second hostname with a different
leaf signed by the same issuer fell from 6.520 s to 5.670 s (13.0%).
Cold TLS 1.2 took 7.420 s, and same-host TLS 1.3 repeats took 3.620 s. The extra table and index use 1,026 bytes per loaded 68K
TLS 1.2 or 1.3 engine. The full 68K PRC grew by 2,312 bytes.
[Stock m515 measurements, cache checks and linked profile](bench/baselines/2026-12-10-dragonball-signer-tables)

## 68K private P-256 key exchange

Against `f7f4755`, median full TLS 1.2 handshake time on the stock-speed
m515 emulator fell from 13.570 s to 7.410 s cold (45.4%) and from
13.400 s to 7.290 s on repeat (45.6%). With a TLS 1.3 server requiring
P-256 after a retry, cold opens fell from 14.470 to 8.370 s and repeat opens
from 11.350 to 5.230 s. The P-256 key exchange now
uses the fixed-schedule 68K product kernels shared with X25519. The
full 68K PRC grew by 2,380 bytes. Peak P-256 stack rose by 164 bytes
for key generation and 142 bytes for agreement on the linked fixture.
[Handshake samples, arithmetic checks and footprint](bench/baselines/2026-12-09-dragonball-private-p256)

## 68K X25519 field squaring

Against `27f1b7a`, median shared-secret computation on the stock-speed
m515 emulator fell from 1,690 ms to 1,550 ms and key generation from
520 ms to 480 ms. Full TLS 1.3 handshakes took 6.730 s cold and
3.615 s warm, down 2.39% and 4.37%. Against published v0.1.13,
the cumulative reductions were 9.85% and 9.51%. The full 68K
library shrank by 238 bytes against the preceding commit.
[Stock m515 timings, arithmetic checks and linked profiles](bench/baselines/2026-12-09-dragonball-x25519-squares)

## 68K X25519 field multiplication

Against `04297b8`, median X25519 key generation on the stock-speed m515
emulator fell from 540 ms to 520 ms and shared-secret computation
from 1,760 ms to 1,690 ms. Full TLS 1.3 handshakes fell from
7.000 s to 6.895 s cold and from 3.875 s to 3.780 s warm. Including the P-256
changes since published v0.1.13, handshake time fell 7.6% cold and 5.4%
warm. The full 68K library shrank by 10 bytes. Both X25519 operations
used 40 additional bytes of peak stack on the linked fixtures.
[Measurements, sample ranges and linked profiles](bench/baselines/2026-12-09-dragonball-x25519-products)

## 68K P-256 field squaring

On the stock-speed m515 emulator, 4,096 public P-256 field squares took
1.430 s, down from 1.660 s (13.9%) against commit `d3f498e`.
Cold TLS 1.3 handshakes fell from 7.155 to 7.000 s (2.2%) and warm
handshakes from 3.910 to 3.875 s (0.9%). Warm CertificateVerify fell
from 940 to 895 ms (4.8%). Together with the preceding multiplication
change, full handshakes took 6.2% less time cold and 3.0% less time warm
than published v0.1.13. The full 68K library shrank by 200 bytes against
`d3f498e`.
[Sample ranges, field timings and linked profiles](bench/baselines/2026-12-09-dragonball-p256-squares)

## 68K P-256 field multiplication

Median full TLS 1.3 handshake time on the stock-speed m515 emulator fell
from 7.465 to 7.155 s cold (4.2%) and from 3.995 to 3.910 s warm
(2.1%) against the published v0.1.13 library. Warm P-256 CertificateVerify
fell from 1,015 to 940 ms (7.4%). A second Karatsuba split cuts a public
field product from 192 to 144 word multiplies. The full 68K library grew
by 938 bytes compared with v0.1.13 built locally with the same toolchain.
Peak verifier stack grew by 48 bytes.
[Stock m515 samples and linked profiles](bench/baselines/2026-12-09-dragonball-p256-products)

## PalmTLS 0.1.13 compared with 0.1.12

On the stock-speed m515 emulator, median TLS 1.3 full handshake time
fell from 12.230 to 7.460 s cold and from 8.460 to 3.990 s warm. On the
Tungsten E2 and Palm TX emulators at 100 MIPS, median AES-128-GCM
upload rates rose by 67–70% and download rates by 55–60%. With
ChaCha20-Poly1305, uploads gained 17% and downloads gained 13%.
These comparisons use the published 0.1.12 libraries and the 0.1.13
GitHub Actions build. The sections below cover individual changes
during development.
[Measurements and methods](https://github.com/palmsnipe/palm-tls/tree/v0.1.13/library/bench/baselines/2026-12-09-release-0.1.13)

## DragonBall P-256 signature verification

Compared with `7b524a5`, median TLS 1.3 handshake time on the stock-speed
Palm m515 emulator fell from 7.955 to 7.435 s cold (6.5%) and from 4.195
to 4.000 s warm (4.6%). The warm P-256 CertificateVerify check took
1.020 s, down from 1.215 s. Four-bit signed windows reduce the number
of point additions. Faster field arithmetic also reduced the cost of
building the larger public table. The cache grew by 512 bytes per loaded
engine. On the linked verifier fixture, peak stack rose from 1,948 to
2,936 bytes for a new key and fell to 1,280 bytes for a repeated key.
[Stock m515 measurements, arithmetic and linked profile](bench/baselines/2026-12-09-dragonball-p256-verify)

## DragonBall X25519 shared secrets

Compared with `78c6ec4`, median X25519 agreement on the stock-speed Palm
m515 emulator fell from 1.860 to 1.770 s with a warm context and from
1.870 to 1.770 s with a cold context. The full TLS 1.3 handshake took
4.195 s warm (down 3.1%) and 7.955 s cold (down 1.4%). Faster field
squaring also cut warm key generation from 570 to 540 ms. The linked
68000 agreement used 13.8% fewer instructions with the same 836-byte
peak stack depth. The full 68K PRC grew by 118 bytes.
[Stock m515 timings, arithmetic and linked traces](bench/baselines/2026-12-09-dragonball-x25519-agreement)

## DragonBall X25519 key generation

Compared with `05ea6f3`, the median warm X25519 key share took 570 ms
instead of 805 ms on the stock-speed Palm m515 emulator. The warm full
TLS 1.3 handshake fell from 4.545 to 4.330 s (4.7%) and the cold full
handshake from 8.310 to 8.070 s (2.9%). Three smaller signed tables
reduce the number of doublings from 43 to 16 and the table reads from
264,192 to 78,336 bytes per key. The full 68K PRC shrank by 1,184 bytes.
Peak stack depth in the linked key generator remained at 1,046 bytes.
[Stock m515 timings, signed comb and linked traces](bench/baselines/2026-12-09-dragonball-x25519-keygen)

## ARM SHA-256 and HMAC-SHA256

Compared with `b17cf8e`, median SHA-256 time fell 14.3% for one block
on both Palm emulators at 100 MIPS. Eight blocks took 16.7% less time
on the Tungsten E2 (PXA255) and 20.5% less on the Palm TX (PXA270).
Across all supported key and message lengths, native HMAC-SHA256 used
17.0–22.3% fewer instructions. Both commands reserved 128 fewer bytes
of native stack, and the ARM image shrank by 4,184 bytes.
Median cold, warm and resumed TLS 1.3 open times were unchanged on
both boards. The largest shift in a mean was 1.33 ms with a 10 ms clock.
[Hash timings, instruction counts and TLS opens](bench/baselines/2026-12-08-arm-sha256)

## ARM P-256 field arithmetic and private table scans

Compared with `8ee0486`, the new ARMlet uses 20.1% fewer instructions for
fixed-base affine multiplication, 20.6% fewer for general-point affine
multiplication and 17.4% fewer for the generator-based ECDSA verification
point operation. At 100 MIPS, mean cold TLS 1.3 open time fell from 235.3
to 224.7 ms on the Tungsten E2 emulator and from 238 to 228 ms on the Palm
TX emulator. Resumed opens remained within 80–90 ms on both builds.
The full ARM library shrank by 1,056 bytes. Peak native stack reservation
for the measured point operations stayed at 4,600 bytes.
[Handshake samples, field timings and arithmetic checks](bench/baselines/2026-12-08-arm-p256)

## ARM ChaCha20-Poly1305 records

Compared with `a99eeae`, median TLS 1.3 upload throughput rose 10.5% on
both the Tungsten E2 and Palm TX emulators at 100 MIPS. Downloads gained
8.3% on each board. Each connection transferred 2 MiB in each direction.
ChaCha20 combines the final rotations with the state addition and processes
most unaligned in-place data a word at a time. Poly1305 uses 20 products
per block instead of 25. Together these changes cut offline 16 KiB sealing
time from 3.75 to 2.97 ms. The full ARM PRC grew by 112 bytes.
[Transfer rates, record timings and stack probes](bench/baselines/2026-12-08-arm-chacha-poly)

## ARM AES-GCM bulk transfers

Compared with the key-reuse build `c68863c`, TLS 1.3 AES-128-GCM median
throughput rose from 692 to 948 KiB/s for uploads and from 640 to 853 KiB/s
for downloads on both the Tungsten E2 and Palm TX emulators at 100 MIPS.
Each direction transferred 256 KiB per connection. The ARMlet keeps AES
rounds in registers, reuses the fixed contributions to the first two
counter-mode rounds and reduces GHASH once per word. A 16 KiB seal used
32.8% fewer native instructions with AES-128 and 29.9% fewer with AES-256.
The full ARM PRC grew by 1,064 bytes.
[Transfer rates, record timings and stack probes](bench/baselines/2026-12-08-arm-aes-bulk)

## Reuse of AES-GCM key schedules and GHASH tables

Compared with the single-call baseline `7f8df49`, reusing the traffic key's
prepared state cut native instructions for a 16-byte seal by 37.5% with
AES-128 and 39.1% with AES-256 on both XScale models. On live 128-byte TLS
records, pooled application throughput rose 1.6–2.9% across the Tungsten E2
and Palm TX emulators, three cipher suites and both directions. For 256 KiB
streams, eight of twelve medians held steady and four improved by one Palm
timer tick. Each active AES direction costs 759 bytes of Palm heap. The
native peak stack reservation is 592 bytes on both builds.
[Per-board timings, verification and memory costs](bench/baselines/2026-12-03-arm-aes-cache)

## One ARM call per AES-GCM record

Compared with `5efde41`, a 16 KiB AES-GCM record takes one native call
instead of 34. On emulated Tungsten E2 and Palm TX devices at 100 MIPS,
both running TLS 1.3 AES-128-GCM, median upload throughput rose from 640
to 692 KiB/s and download throughput from 610 to 640 KiB/s. With AES-256,
the gains were 6.8% uploading and 6.5% downloading. The full ARM PRC grew
by 2,612 bytes. [Record, stack and live TLS benchmarks](bench/baselines/2026-12-03-arm-aes-record)

## XScale AES-GCM record throughput

On the PXA255 and PXA270 models, processing one byte per GHASH reduction
and expanding the key into aligned request storage cut native instruction
counts for 16 KiB records by 13.3% with AES-128 and 11.9% with AES-256.
At a one-byte request offset the reductions were 24.2% and 25.0%.
The ARMlet saves 3,792 bytes and retains its 592-byte peak native stack
reservation. TLS 1.3 handshake medians held steady on the Tungsten E2
and Palm TX emulators. [Record timings, application transfers and stack measurements](bench/baselines/2026-12-03-arm-aes-gcm)

## XScale ChaCha20 record throughput

The interleaved ARMv4T ChaCha20 rounds cut 16 KiB aligned record sealing
from 392,552 to 358,371 ARM instructions and save 3,200 native image bytes.
Warm full and resumed TLS 1.3 handshakes had the same medians on both builds.
[PXA255 and PXA270 measurements and follow-up trials](bench/baselines/2026-12-03-arm-xscale)

## DragonBall P-256 verification with fixed-width field arithmetic

Starting from the variable-base build, the shared 68K field backend and
public Comba arithmetic cut the warm signature phase from 620 to 480 ms
on the same Palm m515 emulator at 16× CPU overclock. The warm full TLS 1.3
handshake fell from 1,300 to 1,150 ms. See the
[fixed-width verification measurements](bench/baselines/2026-11-20-dragonball-field-ecdsa).

## DragonBall variable-base P-256 key agreement

With fixed-base key generation as the baseline, the 68K variable-base
path and shared reducer reduced key agreement from 630 to 470 ms on the
same Palm m515 emulator at 16× CPU overclock. The warm TLS 1.3 handshake
fell from 1,480 to 1,300–1,310 ms. See the
[variable-base measurements](bench/baselines/2026-11-20-dragonball-variable-base).

## DragonBall fixed-base P-256 key generation

The original 68K TLS 1.2 and 1.3 engines used a six-tooth comb for P-256 key
generation. On the same Palm m515 emulator at 16× CPU overclock, the
warm TLS 1.3 handshake fell from 1,910 to 1,470–1,480 ms and key generation
from 630 to 180–190 ms. See the
[fixed-base measurements](bench/baselines/2026-11-20-dragonball-fixed-base)
for repeats, validation, and the PRC size tradeoff.

## DragonBall P-256 signature verification

Starting with the optimized 68K build below, five further rounds reduce
the median warm full TLS 1.3 handshake from 2,130 to 1,910 ms on the same
Palm m515 emulator at 16× CPU overclock. The signature phase falls from
830 to 610–620 ms. Key generation and key agreement each take about
630 ms. See the [five-round ECDSA measurements](bench/baselines/2026-11-20-dragonball-ecdsa).

## DragonBall arithmetic and initialization

Five cumulative changes reduce the median full TLS 1.3 handshake from
2,210 to 2,140 ms with a cold context and from 2,200 to 2,130 ms with a warm
context on the same emulated Palm m515 at 16× CPU overclock. Both results
repeated in fresh sessions. The full 68K PRC grew by 100 bytes.
The [measurement archive](bench/baselines/2026-11-20-dragonball) contains
timings for each round, raw phase profiles, and server confirmations.

## ARM performance experiments

The November 17 snapshots below describe their individual experiment commits.
The release implementation uses the original byte AES S-box, word arithmetic
for MixColumns, and fixed shifts and XORs for GHASH reduction. Use the published
release benchmark for end-to-end comparisons of the shipped binaries.

## Unrolled ChaCha20 record XOR

`ChaChaCrypt` previously walked the 16-word keystream XOR with a
four-instruction loop body plus a counter, branch and address increments: seven
instructions per word. The sixteen words are now fully unrolled, so each word
is one load, one XOR and one store, and the keystream buffer is loaded four
words at a time.

The ChaCha double-rounds, Poly1305 code, block counter, state layout and
request ABI are unchanged.

The baseline is the committed **`45f3c4a`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags and 100 Hz clock. The candidate was reproduced by a
second fresh-session run.

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| ChaCha20-Poly1305, 16 bytes | 195.312 us | 195.312 us | 195.312 us | unchanged |
| ChaCha20-Poly1305, 512 bytes | 312.500 us | 302.734 us | 302.734 us | 3.1% |
| ChaCha20-Poly1305, 4096 bytes | 1171.875 us | 1132.812 us | 1171.875 us | 3.2–6.5% |
| ChaCha20-Poly1305, 16384 bytes | 4218.750 us | 4062.500 us | 4062.500 us | 3.7% |

Large-record throughput rises from about **3793 to 3938 KiB/s** (3.8%). Direct
instruction counts for the whole call on PXA270 fall from **16,001 to 15,583**
(512 bytes), **104,257 to 100,927** (4096 bytes) and **406,847 to 393,535**
(16384 bytes), a 3.3% reduction for the largest record; the 16-byte call is
unchanged. `ChaChaCrypt` falls from about **127 to 75 instructions per 64-byte
block**; the remaining work is the 16 loads, 16 XORs, 16 stores and four
keystream loads. The ten double-rounds of `ChaChaBlock` are already fully
unrolled and account for about 60% of the call. AES-GCM, P-256, SHA-256 and
generic-multiply rows are unchanged.

The native image grows from **49,420 to 49,636 bytes** (+216). Its SHA-256 is
`e5bd1779eeaed6bddbf3504148cb5c0219581784746db5670f19b3538cfb29b1`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. These are
emulator instruction-budget results, not physical XScale cache/pipeline
measurements or end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-chacha-xor](bench/baselines/2026-11-17-arm-chacha-xor).

## AES key schedule in native words

The AES key schedule is now stored as native little-endian words instead of
big-endian bytes, so an aligned request buffer reads each round-key column with
one `LDR` instead of four `LDB` and three `ORR`. Unaligned request buffers keep
the byte-wise reads and produce the same key words.

`AesExpand` computes the schedule in 32-bit words (RotWord, SubWord, Rcon) and
stores it in native order. `AesEncrypt` has an aligned and a byte-addressed
round loop; both share the final S-box round. The AES T-table, GHASH table,
counter handling, record copy, request ABI and chunking are unchanged.

The baseline is the committed **`555efef`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags and 100 Hz clock. The candidate was reproduced by a
second fresh-session run.

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| AES-GCM encrypt, 16 bytes | 141.602 us | 136.719 us | 136.719 us | 3.3–6.7% |
| AES-GCM encrypt, 512 bytes | 742.188 us | 644.531 us | 664.062 us | 10.5–13.2% |
| AES-GCM encrypt, 4096 bytes | 5156.250 us | 4531.250 us | 4531.250 us | 12.1% |
| AES-GCM encrypt, 16384 bytes | 20625.000 us | 17500.000 us | 17500.000 us | 15.2% |
| AES-GCM decrypt, 16 bytes | 141.602 us | 141.602 us | 141.602 us | 3.3% |
| AES-GCM decrypt, 512 bytes | 742.188 us | 644.531 us | 644.531 us | 13.2% |
| AES-GCM decrypt, 4096 bytes | 5156.250 us | 4531.250 us | 4375.000 us | 12.1–14.7% |
| AES-GCM decrypt, 16384 bytes | 20625.000 us | 17500.000 us | 17500.000 us | 15.2% |

Large-record throughput rises from about **776 to 914 KiB/s** (17.8%). Direct
instruction counts for the whole record on PXA270 fall from **11,103 to
10,258** (16 bytes), **70,530 to 61,315** (512 bytes), **506,989 to 437,294**
(4096 bytes) and **2,003,416 to 1,726,361** (16384 bytes), a 13.8% reduction
for the largest record. `AesEncrypt` falls from about **978 to 739
instructions per 16-byte block** (24.5%), because the byte-wise round-key reads
cost about 28 instructions per round. ChaCha20-Poly1305, P-256, SHA-256 and
generic-multiply rows are unchanged.

The native image grows from **48,836 to 49,420 bytes** (+584) because the
aligned and byte-addressed round loops are separate. Its SHA-256 is
`d7c32773297156a43ab86486c99d55f34e3e410cab65be7a02a2015ffef58ecc`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. These are
emulator instruction-budget results, not physical XScale cache/pipeline
measurements or end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-aes-key-schedule](bench/baselines/2026-11-17-arm-aes-key-schedule).

## Word-wide AES-GCM record updates

The AES-GCM UPDATE inner loop previously zeroed a 16-byte block and copied the
record one byte at a time for every 16-byte counter block. Whole blocks now
take a word-wide fast path when the input and output pointers are 4-byte
aligned: four word loads, four XORs with the AES keystream, four word stores to
the output, and four word stores to the GHASH block. Partial blocks and
unaligned pointers keep the byte-wise path. The AES rounds, GHASH table
construction and 32-nibble GHASH block, key schedule, counter handling, request
ABI and chunking are unchanged.

The baseline is the committed **`929c25d`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags and 100 Hz clock. The candidate was reproduced by a
second fresh-session run.

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| AES-GCM encrypt, 16 bytes | 151.367 us | 146.484 us | 146.484 us | 3.2% |
| AES-GCM encrypt, 512 bytes | 820.312 us | 742.188 us | 742.188 us | 9.5% |
| AES-GCM encrypt, 4096 bytes | 5781.250 us | 5156.250 us | 5156.250 us | 10.8% |
| AES-GCM encrypt, 16384 bytes | 22500.000 us | 20625.000 us | 20625.000 us | 8.3% |
| AES-GCM decrypt, 16 bytes | 151.367 us | 146.484 us | 146.484 us | 3.2% |
| AES-GCM decrypt, 512 bytes | 820.312 us | 742.188 us | 742.188 us | 9.5% |
| AES-GCM decrypt, 4096 bytes | 5781.250 us | 5156.250 us | 5156.250 us | 8.1–10.8% |
| AES-GCM decrypt, 16384 bytes | 22500.000 us | 20625.000 us | 20625.000 us | 8.3% |

Large-record throughput rises from about **711 to 776 KiB/s** (9.1%). Direct
instruction counts for the whole record on PXA270 fall from **11,335 to
11,103** (16 bytes), **76,745 to 70,530** (512 bytes), **556,415 to 506,989**
(4096 bytes) and **2,200,994 to 2,003,416** (16384 bytes), a 9.0% reduction for
the largest record. The byte-wise zero/copy loops cost about 208 instructions
per counter block, roughly 10% of the whole record call. ChaCha20-Poly1305,
P-256, SHA-256 and generic-multiply rows are unchanged.

The native image grows from **48,700 to 48,836 bytes** (+136). Its SHA-256 is
`856d3bc57f5b7ae224cd73bdbebb2d65894fc5f44689f444615d0fce23d20e76`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. These are
emulator instruction-budget results, not physical XScale cache/pipeline
measurements or end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-gcm-update](bench/baselines/2026-11-17-arm-gcm-update).

## 32-bit GHASH table construction

GHASH table construction now works on aligned 32-bit words instead of byte
arrays. The four H powers are shifted as words, and each table entry selects
its powers with masks instead of a per-byte conditional branch. The stored
table layout, 4-bit reduction table, AES key expansion, chunking and request
ABI are unchanged.

The baseline is the committed **`0bfec21`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags and 100 Hz clock. The candidate was reproduced by a
second fresh-session run.

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| AES-GCM encrypt, 16 bytes | 190.430 us | 151.367 us | 151.367 us | 20.5% |
| AES-GCM decrypt, 16 bytes | 190.430 us | 151.367 us | 151.367 us | 20.5% |
| AES-GCM encrypt, 512 bytes | 820.312 us | 781.250 us | 820.312 us | 4.5–9.1% |
| AES-GCM decrypt, 512 bytes | 820.312 us | 781.250 us | 781.250 us | 4.5–9.1% |
| AES-GCM encrypt, 16384 bytes | 21875.000 us | 21875.000 us | 21875.000 us | unchanged |
| AES-GCM decrypt, 16384 bytes | 21875.000 us | 22500.000 us | 22500.000 us | unchanged |

The gain is concentrated in the per-record setup. Direct instruction counts for
the GCM START command on PXA270 fall from **7,693 to 3,771** (51.0% fewer) for a
16-byte key with no AAD, and from **9,239 to 5,316** (42.5% fewer) with 13 bytes
of AAD. Large records amortize this setup, so their medians stay within the
10 ms clock quantum. ChaCha20-Poly1305, P-256, SHA-256 and generic-multiply rows
are unchanged.

The native image grows from **48,640 to 48,700 bytes** (+60). Its SHA-256 is
`81f0156f913fa8baee713fc2f94faf3085da6f24263770b432baf55bb2af2650`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. These are
emulator instruction-budget results, not physical XScale cache/pipeline
measurements or end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-ghash-build](bench/baselines/2026-11-17-arm-ghash-build).

## Fully unrolled ChaCha20 rounds

The ten double-rounds of `ChaChaBlock` are now fully unrolled. The quarter-round
macro, block counter, state layout, Poly1305 code and request ABI are unchanged.
The Palm benchmark now also includes `chacha_encrypt_16/512/4096/16384` rows;
the record is sealed in one native call, as in production, and the benchmark
re-copies the 64-byte state before each call because the ARMlet clears its
request copy.

The baseline is the committed **`1a12deb`** library image. Both sides use the
same supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary,
**100 MIPS**, ARMv4T `-Os` flags and 100 Hz clock. The baseline run uses the
previous library image with the new benchmark rows; the candidate was
reproduced by a second fresh-session run.

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| ChaCha20-Poly1305, 16 bytes | 205.078 us | 195.312 us | 195.312 us | 4.8% |
| ChaCha20-Poly1305, 512 bytes | 322.266 us | 312.500 us | 312.500 us | 3.0% |
| ChaCha20-Poly1305, 4096 bytes | 1289.063 us | 1210.938 us | 1171.875 us | 6.1–9.1% |
| ChaCha20-Poly1305, 16384 bytes | 4687.500 us | 4218.750 us | 4218.750 us | 10.0% |

Large-record throughput rises from about **3495 to 3793 KiB/s** (8.5%), and
the 16 KiB record improves **10.0%** in both candidate runs. Direct instruction
counts for the whole call on PXA270 fall from **4,981 to 4,655** (16 bytes),
**17,468 to 16,001** (512 bytes), **114,852 to 104,257** (4096 bytes) and
**448,740 to 406,849** (16384 bytes), a 9.3% reduction for the largest record.
ChaCha20-Poly1305 is the preferred TLS 1.3 record cipher on ARM, so this
reduces TLS 1.3 record sealing/opening cost. Existing AES-GCM, P-256, SHA-256
and generic-multiply rows are unchanged.

The native image grows from **45,476 to 48,640 bytes** (+3,164). Its SHA-256 is
`0a46e40e5769b3ac9c3872ab2b1a3a6dc695bfed483c4feb081df7c2636eab4a`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. The host
benchmark validates the new ChaCha rows against an independent OpenSSL oracle.
These are emulator instruction-budget results, not physical XScale
cache/pipeline measurements or end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-chacha](bench/baselines/2026-11-17-arm-chacha).

## P-256 verification micro-unrolls

Five fixed-size loops in the P-256 verification path are now fully unrolled:
`FeCopy`, `FeIsZero` and `FeEqual` copy/compare all eight limbs without loop
control, `PointSetInfinity` zeroes all eight Z limbs directly, and
`ScalarWnaf` shifts the eight-word scalar window directly. The point formulas,
field arithmetic, table contents, request ABI, CPU allowlist and 68K fallback
are unchanged. The unrolls add no value-dependent control flow or addresses.

The baseline is the committed **`62e48d8`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags, benchmark application code and 100 Hz clock. The
benchmark PRCs differ only in the native image. Five-sample medians from one
candidate run, reproduced by a second fresh-session run:

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| Raw P-256 field square | 5.951 us | 5.798 us | 5.951 us | 2.6% |
| P-256 fixed-base raw output | 7187.500 us | 7187.500 us | 7187.500 us | 4.2% |
| P-256 double-scalar, generator right | 25000.000 us | 23750.000 us | 23750.000 us | 5.0% |
| P-256 double-scalar minimum sample | 26250.000 us | 25000.000 us | 25000.000 us | 4.8% |
| **TLS 1.3 verification `point` phase** | **30000 us** | **20000 us** | **20000 us** | **33.3%** |

Direct instruction counts for `P256Multiply2AddPoint` on PXA270 fall from
**2,566,046 to 2,441,033**, a **4.9%** reduction. That is enough to move the
TLS 1.3 `point` phase median from **30 ms to 20 ms** in both fresh-session
runs. The TLS 1.2 `point` phase median is 20 ms in the repeat run and 30 ms
with a 20 ms minimum in the first run; the single-call phase rows retain the
10 ms Palm clock quantum.

The native image grows from **44,900 to 45,476 bytes** (+576). Its SHA-256 is
`c68a04745b628f280089a826dfe3cf2899acdd6cfa16c5b9ba1758611c379f18`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. The field
control/address trace checks and private-scalar block traces remain identical
across their value sets. These are emulator instruction-budget results, not
physical XScale cache/pipeline measurements or end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-p256-micro](bench/baselines/2026-11-17-arm-p256-micro).

## Fully unrolled SHA-256 compression rounds

The 64-round SHA-256 compression loop is now fully unrolled. Constant round
indices remove the message schedule's circular-buffer masks and the
`round < 16` branch, turning the schedule and round transforms into
straight-line code. The block loop, state update, output encoding and request
ABI are unchanged.

The baseline is the committed **`b5d3f26`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags, benchmark application code and 100 Hz clock. The
benchmark PRCs differ only in the native image. Five-sample medians from one
candidate run, reproduced exactly by a second fresh-session run:

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| SHA-256, one 64-byte block | 48.828 us | 35.400 us | 35.400 us | 27.5% |
| SHA-256, eight blocks | 302.734 us | 195.312 us | 195.312 us | 35.5% |

Direct instruction counts for the compression function on PXA270 fall from
**6,930 to 5,234** for one block (24.5%) and from **34,874 to 21,299** for
eight blocks (38.9%). The candidate also moved the TLS 1.2 verification
`point` phase median from **30 ms to 20 ms** in both runs; the batched P-256
rows are unchanged, so that shift is not attributed to SHA-256 and may reflect
code layout or phase-boundary timing. The TLS 1.3 `point` phase median remains
30 ms.

The native image grows from **36,764 to 44,900 bytes** (+8,136) because the 64
rounds are expanded in place. It remains within the single `armc:1` resource
budget. Its SHA-256 is
`d15c33b245e2c38d2f58091c43f273296dbda10f85c290c623ec43ee6af79937`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. The host
SHA-256 known answers cover one and eight blocks. Field control/address and
private-scalar trace checks remain identical. These are emulator
instruction-budget results, not physical XScale cache/pipeline measurements or
end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-sha](bench/baselines/2026-11-17-arm-sha).

## 32-bit-word generic multiplication and P-256 final-select unroll

The generic TFM multiplication command now packs pairs of 16-bit digits into
32-bit words, multiplies in base 2^32, and splits the product back into the
caller's digit order. The former path performed one 16-bit multiply and two
byte reads/writes per digit pair. The new path quarters the inner-loop count
while preserving odd lengths, zero operands, leading zero digits and the
existing trimmed result length. A 264-word local product buffer is used; a
measured 2048-bit call consumes **1,612 bytes of stack**, less than the
existing RSA multiply path. The final conditional-subtraction selection in
`FeMultiply` is also fully unrolled, removing loop control from every field
multiply.

The baseline is the committed **`9ad9c8a`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags, benchmark application code and 100 Hz clock. The
benchmark PRCs differ only in the native image. Five-sample medians from one
candidate run, reproduced exactly by a second fresh-session run:

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| Generic multiply, 256 bits | 56.152 us | 31.738 us | 31.738 us | 43.5% |
| Generic multiply, 2048 bits | 2656.250 us | 1015.625 us | 1015.625 us | 61.8% |
| Raw P-256 field multiply | 6.104 us | 5.951 us | 5.951 us | 2.5% |
| Raw P-256 field square | 6.104 us | 5.951 us | 5.951 us | 2.5% |
| P-256 fixed-base affine multiply | 9062.500 us | 8750.000 us | 8750.000 us | 3.4% |
| P-256 general-point affine multiply | 27500.000 us | 26250.000 us | 26250.000 us | 4.5% |
| P-256 fixed-base raw output | 7500.000 us | 7187.500 us | 7187.500 us | 4.2% |
| P-256 double-scalar, generator left | 25000.000 us | 23750.000 us | 23750.000 us | 5.0% |

The generic 2048-bit multiply falls from about **265,600 to 101,600
instructions** on the extracted PXA270 image, matching the elapsed-time
reduction. AES-GCM and SHA-256 rows are unchanged.

The native image grows from **36,408 to 36,764 bytes** (+356). Its SHA-256 is
`c517e91b15b243f7cd2db1c89f147c88de7b4d59ca31f8456cb547d5b40996e0`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. The host
suite compares the new generic multiply against an independent base-2^16
schoolbook reference over **5,000 deterministic random cases**, including odd
lengths, zero operands and leading zero digits. Field control/address and
private-scalar trace checks remain identical. These are emulator
instruction-budget results, not physical XScale cache/pipeline measurements or
end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-mul32](bench/baselines/2026-11-17-arm-mul32).

## P-256 field-multiply outer-loop unroll

The eight outer rounds of `FeMultiply` are now fully unrolled. Each round
keeps the multiplicand limbs in registers instead of reloading them from the
stack; the Montgomery cancellation and final conditional subtraction are
unchanged. `FeSquare` uses the same multiplier, so every P-256 field operation
benefits. The change adds no value-dependent control flow or addresses, and the
existing field control/address and private-scalar block trace checks still
compare identical traces across their value sets.

The baseline is the committed **`dc2721c`** image (AES-GCM T-table and
unrolled GHASH). Both sides use the same supplied Frankenpilot / Tungsten E3
session, native `cp-uarm` binary, **100 MIPS**, ARMv4T `-Os` flags, benchmark
application code and 100 Hz clock. The benchmark PRCs differ only in the native
image. Five-sample medians from one candidate run, reproduced exactly by a
second fresh-session run:

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| Raw P-256 field multiply | 7.324 us | 6.104 us | 6.104 us | 16.7% |
| Raw P-256 field square | 7.324 us | 6.104 us | 6.104 us | 16.7% |
| P-256 fixed-base affine multiply | 10000.000 us | 9062.500 us | 9062.500 us | 9.4% |
| P-256 general-point affine multiply | 31250.000 us | 27500.000 us | 27500.000 us | 12.0% |
| P-256 fixed-base raw output | 8437.500 us | 7500.000 us | 7500.000 us | 11.1% |
| P-256 affine map | 1953.125 us | 1640.625 us | 1640.625 us | 16.0% |
| P-256 double-scalar (`u1*G + u2*Q`) | 31250.000 us | 26250.000 us | 26250.000 us | 16.0% |
| P-256 double-scalar, generator left | 28750.000 us | 25000.000 us | 25000.000 us | 13.0% |
| P-256 double-scalar, generator right | 28750.000 us | 25000.000 us | 25000.000 us | 13.0% |

The AES-GCM rows are unchanged, which isolates the field-arithmetic change.
The TLS 1.2/1.3 verification rows retain 10 ms clock quantization. Before the
change every `point` phase sample was **3 ticks** (30 ms); after it, two of
five samples are **2 ticks** (20 ms), so the mean falls from **3.0 to 2.6
ticks (13.3% less)** while the median stays at 3 ticks. Those single-call rows
are not used to claim a precise handshake improvement; the batched native rows
above are.

Instruction counts from the extracted image on PXA270:

| Workload | Baseline | Candidate | Less instructions |
| --- | ---: | ---: | ---: |
| `FeMultiply` | 704 | 598 | 15.1% |
| `PointDouble` | 7,443 | 6,587 | 11.5% |
| `P256Multiply2AddPoint` | 2,911,770 | 2,566,046 | 11.9% |

The native image grows from **34,984 to 36,408 bytes** (+1,424). Its SHA-256 is
`7cb372f8739b31391186dcce8bd75cd06b67d6cba54a2a5f663acb887709e48d`.
All existing ARM profiles and both benchmark apps carry this one ARMv4T image;
no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. Project,
profile and package checks pass. These are emulator instruction-budget results,
not physical XScale cache/pipeline measurements or end-to-end network
throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-p256-unroll](bench/baselines/2026-11-17-arm-p256-unroll).

## AES-GCM T-table rounds and unrolled GHASH

The native AES-GCM record path now encrypts four 32-bit columns per round using
a single **1 KiB Te0 table**. Rotating Te0 right by 8, 16 and 24 bits produces
the three companion tables, so SubBytes, ShiftRows and MixColumns become table
lookups plus word rotations; the final round still uses the S-box because it
has no MixColumns step. GHASH keeps the existing 4-bit table but replaces the
four shifts/XORs for each low nibble with one 16-entry reduction-table lookup,
and the 32-nibble block loop is fully unrolled so every shift and digit
extraction has a constant position. The persistent request layout, 512-byte
chunking, AES key expansion, CPU allowlist and 68K fallback are unchanged.

The baseline is the committed **`b11f759`** image. Both sides use the same
supplied Frankenpilot / Tungsten E3 session, native `cp-uarm` binary, **100
MIPS**, ARMv4T `-Os` flags, benchmark application code and 100 Hz clock. The
benchmark PRCs differ only in the native image. Five-sample medians from one
candidate run, reproduced exactly by a second fresh-session run:

| Operation | Baseline | Candidate | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| AES-GCM encrypt, 16 bytes | 302.734 us | 185.547 us | 185.547 us | 38.7% |
| AES-GCM decrypt, 16 bytes | 302.734 us | 185.547 us | 185.547 us | 38.7% |
| AES-GCM encrypt, 512 bytes | 2109.375 us | 820.312 us | 820.312 us | 61.1% |
| AES-GCM decrypt, 512 bytes | 2109.375 us | 820.312 us | 859.375 us | 59.3% |
| AES-GCM encrypt, 4096 bytes | 15000.000 us | 5625.000 us | 5625.000 us | 62.5% |
| AES-GCM decrypt, 4096 bytes | 15000.000 us | 5625.000 us | 5781.250 us | 61.5% |
| AES-GCM encrypt, 16384 bytes | 60000.000 us | 22500.000 us | 22500.000 us | 62.5% |
| AES-GCM decrypt, 16384 bytes | 60000.000 us | 22500.000 us | 22500.000 us | 62.5% |

Large-record throughput rises from **266.7 to 711.1 KiB/s** in both directions,
a **2.67x** improvement. The 16-byte record improves 38.7%; its remaining cost
includes the per-record key expansion and GHASH table construction. P-256,
SHA-256 and the engine self-test medians are unchanged within the existing
timer quantization. The TLS 1.2/1.3 verification rows move by one 10 ms tick
between runs and are not evidence of a P-256 change.

An instruction-count profile of the extracted image on PXA270 explains the
change: an AES-128 block falls from 4,223 to 1,041 instructions, and a GHASH
block falls from 1,326 to 822. The native image grows from **30,592 to 34,984
bytes** (+4,392), including the 1 KiB AES table, the 64-byte reduction table
and the unrolled GHASH code. Its SHA-256 is
`50438f7841fb7d7eea52fd9ccaa5e3cf2564b0d0ec61c05ac1a89294d99cfd0d`.
All existing ARM profiles and both benchmark apps carry this single ARMv4T
image; no processor-specific PRC is added.

Host C and the extracted image under **TI925T and PXA270** pass 336 AES-GCM
records, 99 ChaCha records, 1,881 raw-field chains, 69 inversions/maps, 88
scalar products, 181 double-scalar cases, 432 order preparations, 270 point
validations, 30 ECDSA valid/tampered cases, 397 Ed25519 field cases and 79
public-key arithmetic cases, with request alignment offsets 0–3. The T-table
output matches the former byte implementation on 2,000 host key/block trials.
Project/profile/package checks and the native instruction-attribute rejection
tests pass. The T-table and reduction table remain secret-indexed lookups, the
same access class as the existing AES S-box; these are emulator
instruction-budget results, not physical XScale cache/pipeline measurements or
end-to-end network throughput.

Raw samples, manifests, comparisons and the candidate source diff are saved
under [bench/baselines/2026-11-17-arm-aes](bench/baselines/2026-11-17-arm-aes).

## Release 0.1.3 to 0.1.4

The common-ABI, profiling-disabled benchmark compares the **published 0.1.3
binary** against the CI-built 0.1.4 release with its ChaCha20 support retained.
Two runs give cold full medians **1510 → 570 ms** (62% less time), warm full
**1320 → 350 ms** (73% less), and resumed **580 → 170 ms** (71% less).
The external API timer includes engine/context/trust/keyshare setup. Both
versions negotiate ChaCha20-Poly1305 and validate the same eight-root trust
bundle. Both releases use the same pinned CI toolchain image. This is 100 MIPS emulator
comparison data, not physical-device timing. See the [raw data and method](bench/baselines/2026-11-01-release-013-014/README.md)
and [release notes](../docs/releases/0.1.4.md). Earlier sections below compare
individual development stages, not published 0.1.3.

## Cold startup and public CA PEM loading

The optional session profile now extends to **400 bytes** and separates cold
engine loading from trust-store processing. The earlier 240/288-byte results,
trap offsets, and handshake boundaries remain unchanged. Seven loader phases
partition `loadTicks`; five trust slots partition the main exclusive Trust
phase. Call counts distinguish sub-tick work from absent work. The reserved
trust-cache slot is currently zero. [API.md](API.md#cold-start-and-trust-loading-profile)
describes the extension.

The profile-only baseline (`995460c` plus the saved support patch) reproduces
the earlier **660 ms** cold total. It identifies two measurable costs: CA PEM
conversion occupies roughly **110–130 ms** of the 150 ms eight-root trust load;
loader relocation takes roughly **50 ms**, native qualification/initialization
50–60 ms, and per-engine rejection-test qualification about **40 ms**. Resource
setup/copy and wolfSSL initialization are below a tick in this fixture.

Three optimizations preserve validation and compatibility:

- CA PEM input now uses wolfSSL's existing public-data Base64 decoder, as
  other public certificates already do. Private/encrypted key decoding keeps
  its constant-time decoder. Certificate parsing and all restrictions remain
  unchanged. Differential tests compare both actual decoders on **33,915**
  valid/malformed/capacity cases, including every byte in each quartet position,
  whitespace, padding, embedded NULs, truncation, random input, and output
  guard bytes.
- Relocation uses aligned 32-bit accesses in its writable scratch buffer,
  replacing two `MemMove` system calls per four-byte relocation. Storage still
  receives its final contents through `DmWrite`. Per-segment bounds reduce
  repeated table scans while retaining support for unsorted tables. The fixed
  linker-bank mapping uses a checked arithmetic lookup with a build-time layout
  assertion. New tests cover all bank boundaries, unsorted entries, alignment,
  overflowing/truncated offsets, bad segments/version, allocation failure,
  write failure, and scratch cleanup.
- Startup qualification restores only the generator's 16 used TFM limbs,
  the one higher limb touched by a negative test, and Z's used limb/sign.
  It avoids repeatedly clearing all 264 limbs. Every positive/rejection case
  and its expected wolfSSL error remains in place; no startup check is removed.

The investigated wolfSSL 5.9.4 certificate-cache serializer does **not** retain
all signer policy fields, including path-length, key-usage, and name-constraint
information. Persisting/restoring it would not preserve the requested trust
rules. That cache remains disabled. The existing exact-byte context/trust-store
reuse remains active; this change speeds normal loading and keeps full
certificate processing rather than introducing a lossy cache format.

Both sides use the same 400-byte profiling application, wolfSSL 5.9.4,
CA/leaf fixture, eight P-256 roots (4,560 PEM bytes), ARMv4T `-Os` target,
supplied Frankenpilot/E3 session, emulator binary, and **100 MIPS**. The baseline
support patch adds profiling only. Final changes are the CA decoder selection,
relocator, and test-vector initialization. No native arithmetic, CPU allowlist,
trust corpus, session-resumption policy, or TLS algorithm changes are mixed in.

Five-sample medians, first run / repeat:

| Case | Profiled baseline | Final |
| --- | ---: | ---: |
| Cold load + full handshake, cached-context configuration | 660 / 660 ms | 580 / 570 ms |
| Cold engine load alone | 150 / 150 ms | 100 / 100 ms |
| Cold full handshake alone | 510 / 510 ms | 470 / 470 ms |
| Warm full handshake, cached context | 360 / 360 ms | 360 / 360 ms |
| Warm resumed handshake, cached context | 170 / 170 ms | 170 / 170 ms |
| Full handshake with context reuse disabled | 510 / 510 ms | 470 / 470 ms |
| Resumed handshake with context reuse disabled | 320 / 320 ms | 290 / 290 ms |

Cold setup improves **12.1–13.6%**. The combined cold median is calculated from
paired load/handshake samples before taking the median; component medians need
not sum to it. Final cold-load samples span 100–110 ms, full-handshake samples
470–480 ms, and paired totals 570–580 ms. Warm cached traffic is unchanged
within the 10 ms clock resolution, as intended.

The final profile reports roughly **70 ms** for PEM conversion, 40 ms for CA
decoding, and zero/sub-tick other/insertion work. Per-engine qualification falls
from about 40 to **10 ms**, and relocation from about 50 to **40 ms**. The
remaining native known-answer tests take 50–60 ms and are retained. These
per-phase medians need not sum exactly to period medians.

Each full run independently confirms **20 full and 10 resumed TLS 1.3**
P-256/AES-128-GCM connections, plus trust ownership/identity, wrong CA/hostname/
mode rejection, purge, cancellation, slot isolation, and TLS 1.2 full/resumed
regressions. A separately launched, unchanged older benchmark app also passes
against the final library using the **240/288-byte profile APIs**. The offline
Palm benchmark passes both **52/188-byte self-test results**. Project/profile/
package checks, the complete wolfSSL patch stack, host arithmetic oracles,
and TI925T/PXA270 arithmetic/control-address traces pass. The new nested trust
profiler and startup result reader have positive/rejection tests.

These are instrumented local emulator measurements with a 100 Hz Palm clock;
DNS/TCP setup is excluded. They do not establish physical Palm or Internet
latency. No attempt is made to hide setup by moving it outside the existing
timing boundary. A rebuild after adding a compile-time assertion changed only
Palm database timestamps; all resources were verified identical and the exact
measured PRC was retained for the final ABI/offline runs.

All existing ARM profiles and both benchmark applications retain the same
single **34,760-byte ARMv4T image**, SHA-256
`10a7c6649b46968ae19bf10259492e95edb8b48a535729977435516639d32ccd`.
There is no additional CPU-specific PRC. The measured final full library SHA-256
is `8007c33fbd8f9fcf1176150278173a3fb8a3db46f5fa687da3f813f0b718cecd`.
Repeated raw samples, loader/trust details, server logs, ABI/offline regressions,
metadata, and the profile-only baseline support patch are in
[bench/baselines/2026-11-01-startup](bench/baselines/2026-11-01-startup).

## Native P-256 public-key validation

Built-in P-256 public-key validation now crosses to the shared ARMlet for the
curve equation. The bridge preserves the original check order and errors:
unsigned X and Y must be below `p`, then Z must be positive affine one, then
`y^2 = x^3 - 3x + b (mod p)` must hold. Negative, oversized, `p`/`p+1`,
non-affine, and off-curve inputs remain rejected. Raw native coordinates are
checked for canonical range **before** Montgomery conversion, so a forbidden
encoding cannot become valid through reduction. The native command writes no
request/output bytes.

There are two narrowly scoped wolfSSL hooks. The built-in P-256
`wc_ecc_point_is_on_curve` path can avoid generic curve loading and modular
arithmetic. The internal equation-only hook requires exact positive `p`,
`a=p-3`, and `b` parameters; it deliberately preserves that function's original
Z-independent contract. It returns only an equation result. Existing callers
still perform their infinity, coordinate, order/subgroup, curve-ID, and
private-key checks. Other domains, disabled/unavailable ARM math, and unknown
native statuses retain the original implementation. Custom indices do not
bypass the public curve-loading path. No verification mode or TLS rule is
weakened, and the public trap/structure ABI is unchanged.

The baseline is the unchanged **`feaadb3`** build. Both sides use identical
wolfSSL 5.9.4 configuration, detailed profiler, trust/leaf fixture, benchmark
application code, emulator/session, ARMv4T `-Os` settings, and **100 MIPS**.
The benchmark application's resources differ only in `armc:1`; the library
also contains the new 68K validation bridges, vendor hooks, and startup tests.
Two fresh session runs per build each contain five samples of six connection
cases and the existing authentication/session regressions.

Five-sample medians, first run / repeat:

| Operation | Baseline | Native validation |
| --- | ---: | ---: |
| Warm full handshake, cached context | 410 / 410 ms | 360 / 350 ms |
| Resumed handshake, cached context | 190 / 190 ms | 170 / 170 ms |
| Full handshake, context reuse disabled | 570 / 570 ms | 510 / 510 ms |
| Resumed handshake, context reuse disabled | 340 / 340 ms | 320 / 320 ms |
| Cold full handshake, after purge | 570 / 570 ms | 510 / 510 ms |
| Cold engine loading, separate from handshake | 130 / 130 ms | 150 / 150 ms |

Warm full handshakes improve **12.2–14.6%** and cached resumed handshakes
**10.5%** in these runs. Warm full final samples span 350–360 ms versus
410–420 ms; cached resumed final samples span 160–170 ms versus 180–190 ms.
The expanded startup tests add a measured 20 ms to cold engine loading.
Cold load plus full handshake therefore moves from about **700 to 660 ms**,
rather than the 60 ms handshake-only saving. Loading is still excluded from
`handshakeTicks`, exactly as in the baseline.

The detailed profile confirms that validation remains active: the peer-point
phase has one entry per handshake but falls from **20 ms to zero measured
ticks**. Total key agreement moves from about **100 to 80 ms**. Full-handshake
certificate handling moves from roughly 40 to 20 ms and the two signature
checks from 190 to 170 ms. This shows that validation also benefits the
certificate paths. Scalar-multiplication, key generation, trust-store identity,
resumption policy, and the selector fix are unchanged. A zero-tick phase means
less than the 10 ms clock resolution, not zero work; per-phase medians need not
sum to median totals. No standalone sub-tick validation latency is claimed.

Each run independently confirms **20 full and 10 resumed TLS 1.3 connections**
using P-256 and `TLS_AES_128_GCM_SHA256`, strict CA/hostname verification, and
the same eight-root, 4,560-byte trust bundle. Owned/exact trust, changed
hostname/mode and bad-CA rejection, purge, cancellation, slot isolation, and
TLS 1.2 full/resumed regressions pass. These are loopback OpenSSL 3.5.9
handshakes on the supplied Frankenpilot/E3 session, including instrumentation
overhead; they do not establish physical Palm or Internet latency.

The new native command is qualified before enabling acceleration with valid,
off-curve, and out-of-range inputs plus unchanged-output checks. Each installed
TLS 1.2/1.3 engine also executes 14 positive/rejection cases and null/invalid
index checks through the real wolfSSL API at startup. A failure disables
acceleration and rechecks through the software path. This qualification uses
an index below `ECC_CUSTOM_IDX` for the invalid-index case: wolfSSL treats
`-1` as the custom-domain sentinel. Full-key infinity/order/private checks
remain in their existing callers rather than being replaced by the fast hook.

Host and **TI925T/PXA270** oracles pass **270 point-validation cases**, including
independently derived curve constants, small-X valid points, negative-Y
partners, random points, perturbed coordinates, canonical boundaries, malformed
headers, request alignment 0–3, and unchanged request/output buffers. The host
bridge test compiles the production bridge together with the actual kernel
and checks negative/wide integers, Z, error precedence, exact domain matching,
disabled/missing engines, and unknown native statuses. All existing AES-GCM,
field, scalar, inversion/map, order, ECDSA, field trace, and secret-scalar trace
checks pass. Project/profile/package checks and actual Palm execution of both
self-test result sizes also pass. The complete vendor patch stack reproduces
the cached source, and the non-ARM archives retain the software validation.

The native image grows **536 bytes**, from 34,224 to **34,760 bytes**, SHA-256
`10a7c6649b46968ae19bf10259492e95edb8b48a535729977435516639d32ccd`.
All existing ARM profiles and both benchmark apps share this one ARMv4T image.
The CPU allowlist and fallback policy are unchanged; no processor-specific PRC
is added. The full ARM library grows 4,056 bytes, including bridges and startup
checks. Its final SHA-256 is
`ec2d255056c5daa394464a65f472fa815cc43e3a18888b880981b4c9801953c5`.

Raw repeated handshake samples, detailed phase counters, public server
configuration/logs, manifests, and the offline ABI regression are saved under
[bench/baselines/2026-11-01-p256-validation](bench/baselines/2026-11-01-p256-validation).

## ECDHE peer-point multiplication with mixed-coordinate additions

The arbitrary-point private-scalar path now batch-normalizes its table of
`Q..15Q` with one field inversion, selects only affine X/Y coordinates with
full-table scans, and uses mixed additions in the fixed 64-window radix-16
loop. Fixed-base key generation, public double-scalar arithmetic, the volatile
selector reads, CPU allowlist, and fallback are preserved.

The loop has a bounded exceptional case that avoids an extra doubling on
every addition. Before addition the accumulator is `16*prefix*Q`. For a valid
nonzero P-256 point of prime order `n`, equality with `digit*Q` requires
`16*prefix = n+digit`: earlier windows are smaller than `n`, and `2n > 2^256`.
Since `n mod 16 = 1`, this can occur only for digit 15 in the final window,
at input scalar `n+30`. The implementation precomputes `30Q` once in the
otherwise unused table-zero slot and selects it without branching. Zero digits
perform a dummy addition and select the old accumulator; opposite and infinity
cases use masks. This helper is specific to the documented fixed-window loop,
not a general complete mixed-addition routine. Scalars zero and `n` still fail
with output unchanged. Tests include `n+30`, values above `n`, sparse/dense
scalars, both coordinate-return modes, and unaligned requests.

An optional **288-byte session profile** extends the existing 240-byte result
without changing it or adding a trap. Its five exclusive phases separate peer
import, validation, scalar multiplication, affine mapping, and remaining
setup/export/cleanup. Nested validation is excluded from import; detail ticks
sum exactly to the enclosing key-agreement phase. Hooks are active only inside
profiled TLS 1.3 handshake key agreement. Existing phase and self-test ABIs
remain valid; [API.md](API.md#detailed-ecdhe-profile) describes the extension.

The baseline is `6adbf09` plus the **same** detailed profiling and benchmark
support, with its original native arithmetic. Both configurations use identical
wolfSSL 5.9.4 archives, trust/leaf fixtures, emulator/session, ARMv4T `-Os`
settings, and **100 MIPS**. Resource comparisons show that both the library and
handshake application PRCs differ **only in `armc:1`**. This comparison isolates
the native kernel; no context-cache or timing-boundary changes are mixed in.

Five-sample medians from two fresh emulator sessions per handshake build:

| Operation | Baseline first / repeat | Optimized first / repeat |
| --- | ---: | ---: |
| Native arbitrary-point affine multiply | 75 ms | 65 / 65 ms |
| Warm full handshake, cached context | 430 / 420 ms | 420 / 410 ms |
| Resumed handshake, cached context | 190 / 200 ms | 190 / 190 ms |
| Full handshake, context reuse disabled | 580 / 580 ms | 570 / 570 ms |
| Resumed handshake, context reuse disabled | 350 / 350 ms | 340 / 340 ms |
| Cold full handshake, after purge | 580 / 580 ms | 570 / 570 ms |
| Warm full key-agreement phase | 110 / 110 ms | 100 / 100 ms |

Both optimized native runs reproduce the **13.3%** improvement, including the
additional table normalization. The native suite batches four operations per
sample; final samples span 62.5–65 ms versus baseline 72.5–75 ms. Fixed-base
multiplication remains 26.25 ms, mapping 3.44 ms, and raw field multiplication
12.82 us. The roughly 10 ms warm-full improvement is reproduced; cached
resumption overlaps the baseline at the 10 ms clock resolution, so a reliable
percentage improvement for that case is not established. Cold engine loading
remains separate at 130–140 ms. Per-phase medians need not sum to total medians.

Detailed warm-full profiles place validation around **20 ms**, multiplication
at **70–80 ms before / 70 ms after**, mapping at 0–10 ms, and other setup at
about 10 ms. These phase samples are coarser than the native batched measurement.
Zero import/mapping ticks mean sub-tick work when entry counts are nonzero.
Each handshake run independently confirms 20 full and 10 resumed TLS 1.3
connections using P-256/AES-128-GCM and the same eight-root, 4,560-byte CA bundle.
Owned trust, bad CA/hostname/mode, purge, cancellation, slot isolation, and real
TLS 1.2 full/resumed regressions all pass. Measurements include profiling
and native-call overhead; they establish emulator behavior, not physical Palm
or Internet latency.

The final image grows **320 bytes**, from 33,904 to **34,224 bytes**, SHA-256
`e8a1178462e295ca8c80e0f541031c9587d5a80b8f1827e6c1782e10beaf9bbd`.
All existing ARM profiles and both benchmark apps share this single ARMv4T
image; no CPU-specific PRC is introduced. A native execution probe observed
3,840 bytes of stack use versus 3,552 for the baseline for a mapped general
multiplication; this is a measured call, not a whole-application stack bound.

Project/package checks, host integer oracles, and the extracted native image
pass on **TI925T and PXA270**: 168 AES-GCM records, 1,881 raw-field chains,
69 inversions/maps, 84 scalar products, 85 double-scalar cases, 432 order
preparations, and 24 valid/tampered ECDSA cases, with request alignment 0–3.
New tests compare complete basic-block and data-address traces for scalars
`1`, `n-1`, a sparse pattern, and `n+30` on the same peer point, with translation
caches flushed and nonempty trace checks. Existing field instruction/address
traces also pass. These preserve tested control/address behavior, without
claiming physical constant-time multiplication on every processor. Profiler
nesting, overflow, idle/inactive checks, slot isolation, and tick wraparound
pass; the vendor patch stack reproduces cleanly and ECC compiles with profiling
disabled. Actual Palm PRCs exercise the extended/old profile APIs and both
self-test result sizes.

Raw data, both handshake repeats, native samples, binary manifests, independent
server logs and the baseline support patch are saved under
[bench/baselines/2026-11-01-ecdhe-mixed](bench/baselines/2026-11-01-ecdhe-mixed).
The final library SHA-256 is
`e6e5c288d4d9a61a26d09613c423086c967210471d4e098f71a1db180bf8f1c1`.

## TLS 1.3 phase profiling and context/trust-store reuse

TLS 1.3 now exposes opt-in, per-session exclusive timings for context creation,
trust loading, client key-share generation, key agreement, certificate handling,
signature checks, HKDF, Finished, records, network callbacks, tickets, idle gaps,
and remaining work. Handshake and post-handshake periods are separate, so
NewSessionTicket processing is visible rather than folded into the handshake.
Each period includes entry counts and a balanced-scope completion flag. The
new 240-byte result uses an appended trap; existing trap offsets and structure
sizes remain unchanged. [API.md](API.md#tls-13-session-phase-profiling) documents
the boundaries and lifetime.

The handshake timer now starts **before context/trust setup and TLS 1.3
key-share generation**. Earlier releases omitted this setup from the timer.
Engine loading remains a separate field; caller DNS/TCP setup is excluded.
Consequently, these figures should not be compared directly with older
handshake timings or the offline crypto self-test.

Each TLS 1.3 slot retains its configured wolfSSL context and parsed trust store
on normal close. Reuse requires the same hostname, verification mode, and exact
owned trust bytes. Resumption uses the same exact-byte identity, replacing the
previous hash-only check. Every connection gets a fresh SSL object, ephemeral
key share, I/O bindings, SNI, and hostname validation. Cancellation/terminal
handshake failure discards cached state; purge and library close free all
retained allocations. TLS 1.1/1.2 retain their fresh-context behavior.

The comparison uses **the same final PalmTLSArm PRC** with context reuse
disabled/enabled through a diagnostic session option. Both sides enable phase
profiling and use wolfSSL 5.9.4; this isolates context reuse rather than
comparing an older, differently timed library. Two independent runs each
contain five samples per case (30 timed connections), through the public
session API and a real local OpenSSL TLS server. The server independently
confirms **20 full and 10 resumed TLS 1.3 connections per run**. Warm full
connections omit the resumption option, so their improvement is not ticket
reuse.

Five-sample medians, reproduced in both runs:

| Connection | Context reuse disabled | Context reuse enabled | Less handshake time |
| --- | ---: | ---: | ---: |
| Cold full, after engine purge | 580 ms | 580 ms | — |
| Warm full, no ticket offered | 580 ms | 420 ms | 27.6% |
| Resumed, warm engine | 350 ms | 200 ms | 42.9% |

Cold engine load is an additional **130 ms** in both modes; warm cases have
zero load time. Within the cached configuration, resumption reduces 420 ms
full handshakes to 200 ms, a **52.4%** reduction. Full samples span 570–580 ms
without context reuse and 420–430 ms with a warm context; cached resumed
samples span 190–200 ms.

The exclusive phases explain the change. The eight-root CA bundle takes
roughly **150–160 ms** to copy/load when a context is created and has **zero
trust-load calls** on a context hit. Full handshakes spend about **40 ms** in
certificate handling and **190 ms** across two signature checks; both phases
have zero calls on resumed handshakes. Fresh key-share generation still takes
40–50 ms and shared-secret processing about 110 ms in both cases. HKDF takes
10–20 ms, with 20 profiled calls on full and 26 on resumed handshakes. Tickets
are processed in the post-handshake period and actually retained for reuse.
Per-phase medians need not sum to the median total.

The fixture has **eight P-256 roots / 4,560 PEM bytes**, a root-signed P-256
leaf, strict CA and hostname verification, and negotiates P-256 with
`TLS_AES_128_GCM_SHA256`. Tests use the supplied Frankenpilot / Tungsten E3
session at **100 MIPS**, loopback native networking, and OpenSSL 3.5.9. These
are real protocol handshakes in an emulator, with instrumentation overhead;
they do not establish physical-device or Internet latency. The Palm clock is
100 Hz: a zero-tick record/network/Finished phase can be shorter than 10 ms,
not cost-free. Trust-store savings depend on the application's CA corpus.

The memory tradeoff is deliberate: each of two slots may retain a wolfSSL
context, parsed CAs, an owned trust copy, and a separate trust copy for its
saved ticket while idle. Heap usage is not quantified by this benchmark.
`PalmTlsLibPurgeCache` or library close releases these allocations. Context
reuse operates without enabling profiling or ticket resumption.

Both emulator runs also pass owned-buffer/exact-byte trust checks, changed
hostname/verification-mode and bad-CA rejection, exact-peer verification,
purge, cancellation during opening, interleaved cooperative slot isolation,
and independently confirmed TLS 1.2 full/resumed handshakes. Host tests check
phase nesting, tick wraparound, disabled hooks, idle accounting and overflow,
plus 70,000 session-ID allocations across wraparound with active/retained IDs.
The complete wolfSSL patch stack reproduces the cached instrumented sources;
the touched sources also compile with profiling disabled. Project/package
checks, existing offline Palm self-test ABIs, and TI925T/PXA270 crypto and
trace oracles pass.

No native arithmetic or CPU dispatch changes are introduced. Every existing
ARM profile and the benchmark retain the same **33,904-byte ARMv4T image**,
SHA-256 `4c8e5b1840f1a1807324ebd307fd89872902df00d65586d0e9ba4a2792a2d743`.
The CPU allowlist and fallback remain unchanged; there is no additional
CPU-specific ARM PRC.

Raw samples, phase counters, public server configuration/logs, binary hashes,
and repeated summaries are saved under
[bench/baselines/2026-11-01-tls13-context](bench/baselines/2026-11-01-tls13-context).
The manifests identify `dd5c977` plus this uncommitted implementation; both
runs use library SHA-256
`5c3aaed2fd8c3c7f42e9296b35110fddd0f95b03e074c793ab44f4188db2e8b0`.
[bench/README.md](bench/README.md#full-and-resumed-tls-13-handshakes) gives the
reproduction command. No private fixture keys, SDKs, ROMs, or session images
are archived.

## Field squaring through the integrated multiplier

`FeSquare(result, value)` now calls `FeMultiply(result, value, value)`.
The integrated multiplier consumes all input limbs before writing its output,
so the existing in-place calls remain valid even when both inputs and the
output alias. The former Comba squarer and its unused column-accumulation
helper are removed. The wide reducer stays available for diagnostics.
`FeSelect`, including both volatile operand reads, is unchanged from `865b973`.

A fresh clean baseline was built from `865b973`; its native image matches that
commit's **33,976-byte** image and SHA-256. Both sides use identical wolfSSL
5.9.4 archives, benchmark workloads, selector fix, ARMv4T `-Os` flags, emulator
binary, supplied Frankenpilot / Tungsten E3 session, and **100 MIPS** setting.
The benchmark PRCs differ only in `armc:1`. This comparison changes no workload,
diagnostic command, public API, CPU allowlist, or fallback path.

Five-sample medians:

| Operation | Comba baseline | Integrated product | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| Raw Montgomery square | 18.92 us | 12.82 us | 12.82 us | 32.3% |
| Native fixed-base affine multiply | 30 ms | 26.25 ms | 26.25 ms | 12.5% |
| Native general-point affine multiply | 87.5 ms | 75 ms | 75 ms | 14.3% |
| Native affine map | 5 ms | 3.44 ms | 3.44 ms | 31.3% |
| Native generator double-scalar operation | 72.5 ms | 60 ms | 60 ms | 17.2% |
| TLS 1.2/1.3 shared-secret calculation | 100 ms | 80 ms | 80 ms | 20.0% |
| TLS 1.2/1.3 complete ECDSA verification | 100 ms | 90 ms | 90 ms | 10.0% |

Both optimized runs reproduce these medians. Raw multiply and wide-reduction
medians remain 12.82 us and 9.16 us. Field measurements use the existing
128-operation chains and count each operation; native call/marshaling overhead
is amortized, not excluded. Integrated timings have 10 ms resolution: optimized
shared-secret and verification samples span 80–90 ms. These are emulator
instruction-budget measurements, not physical-device or network-handshake
performance. Other native workloads remain within timer quantization.

The simpler implementation is retained: the image shrinks **72 bytes**, from
33,976 to **33,904 bytes**. All existing ARM profiles and the benchmark contain
the same single ARMv4T image, SHA-256
`4c8e5b1840f1a1807324ebd307fd89872902df00d65586d0e9ba4a2792a2d743`.
No CPU-specific variant or additional ARM PRC is introduced.

Project/profile/package checks and independent crypto oracles pass, including
1,881 raw-field chains, 85 double-scalar cases, 69 inversions/maps, 64 scalar
products, 432 order preparations, 24 valid/tampered ECDSA cases and 168 AES-GCM
records. The extracted image passes on **TI925T and PXA270** CPU emulation,
including active instruction/data-address trace checks over 20 operand pairs
per field operation. Cloudpilot separately validates actual Palm OS native
calls, both self-test result sizes, ECDSA rejection cases and wolfSSL AES-GCM.
The trace checks preserve the selector fix's tested behavior; they do not
prove physical constant-time execution on every Palm processor.

Raw samples, manifests and both comparisons are saved under
[bench/baselines/2026-11-01-p256-square](bench/baselines/2026-11-01-p256-square).

## P-256 fixed-prime Montgomery reduction and field benchmarks

Both the integrated field multiply and the wide reducer used by squaring now
share `FeCancelP256Digit`. In radix `B=2^32`, the P-256 prime has limbs
`(B-1,B-1,B-1,0,0,0,1,B-1)`. The cancellation multiplier is the low limb
itself. Its first product cancels exactly; the remaining steps use the fixed
zero/unit limbs and `(m<<32)-m` for `m*(B-1)`. This removes the generic
prime-limb scan while preserving the existing Montgomery domain and final
conditional subtraction. Each accumulation fits an unsigned 64-bit word; loop
bounds and addresses do not depend on carries. Apple Clang still chooses
`UMLAL` for some all-ones products; this is portable C, not a new ISA backend.

The audit also caught an existing compiler transformation in `FeSelect`:
Clang replaced mask selection with a conditional pointer and loaded only one
operand. The selector now explicitly reads both operands through volatile
pointers before selecting their values. The final ARM assembly has two fixed
loads and a register selection. An instrumented negative check detects the
original address variation; the final build passes. This fix also preserves
both reads in the private point-table selector. The results below include its
cost, rather than reporting the reduction-only experiment as the final build.

Three new internal diagnostic operations exercise the actual shipped kernels.
Each call chains 128 dependent raw-residue multiplies, squares, or reductions.
The CSV counts all 128 operations, amortizing the native crossing and byte
marshaling. Final residues are checked against independent Node BigInt
arithmetic. These timings include the diagnostic loop and its overhead; they
are not bare instruction-cycle counts. Ordinary wolfSSL calls do not dispatch
these diagnostics, and the public Palm library trap ABI remains unchanged.

The baseline retains `3676d42` arithmetic/selection and adds the same diagnostic
command and workloads as the candidate. The saved `baseline-support.patch`
applies to that commit to reproduce the baseline source. Both builds use
wolfSSL 5.9.4 with the fast hex parser, Apple Clang's shared ARMv4T `-Os` target,
the same emulator binary/session, and **100 MIPS**. The benchmark PRCs differ
only in `armc:1`, so their measurement code is identical.

Five-sample medians from the supplied Frankenpilot / Tungsten E3 session:

| Operation | Baseline | Final | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| Raw Montgomery multiply | 17.70 us | 12.82 us | 12.82 us | 27.6% |
| Raw Montgomery square | 23.80 us | 18.92 us | 18.92 us | 20.5% |
| Raw wide reduction | 14.04 us | 9.16 us | 9.16 us | 34.8% |
| Native fixed-base affine multiply | 33.75 ms | 28.75 ms | 30 ms | 11.1–14.8% |
| Native general-point affine multiply | 105 ms | 87.5 ms | 87.5 ms | 16.7% |
| Native affine map | 6.25 ms | 5 ms | 5 ms | 20.0% |
| Native generator double-scalar operation | 90 ms | 72.5 ms | 72.5 ms | 19.4% |
| TLS 1.2/1.3 shared-secret calculation | 120 ms | 100 ms | 100 ms | 16.7% |
| TLS 1.2 complete ECDSA verification | 110 ms | 100 ms | 100 ms | 9.1% |
| TLS 1.3 complete ECDSA verification | 110 ms | 100 ms | 90 ms | 9.1–18.2% |

Integrated operation timings have 10 ms resolution: final verification
samples span 90–100 ms. The exclusive point phase moves from a 100 ms median
in this fresh baseline to 80 ms (70–80 ms in the repeat). Phase boundaries
and native batch sizes can shift results by one tick; use the raw samples
rather than interpreting sub-tick differences as physical speedups. Other
native algorithms remain within timer quantization. No physical-device or
network-handshake performance is established by these measurements.

The image grows from **33,848 to 33,976 bytes** (+128) for the reduction and
selector changes. Relative to `3676d42`'s 33,340 bytes, the total increase is
636 bytes, including the shared diagnostics. All existing ARM PRC profiles
and the benchmark carry the same single ARMv4T image, SHA-256
`237fa0f6a18472769e586debb5397e363da48bba3754124574281883dea42bc4`.
The CPU allowlist and 68K fallback are preserved; no CPU-specific PRC is added.

Project/profile/package checks pass. Python integer oracles check **1,881 raw
field chains**: zero, limb carry boundaries, values near `p`, random residues,
counts through 255, and wide inputs through `p*R-1`, with request alignment
0–3. Existing 85 double-scalar, 64 scalar-product, 69 inverse/map, 432 order
preparation, 24 valid/tampered ECDSA and 168 AES-GCM cases also pass on host C
and the extracted image on **TI925T and PXA270** CPU emulation. Native trace
checks compare both instruction and data-address sequences across 20 operand
pairs per operation with a fixed public count. Instrumentation flushes cached
translations and requires nonempty traces. These are execution/address checks,
not a proof of physical constant-time multiplication on every processor.
Cloudpilot separately exercises real Palm OS native calls, the original and
extended self-test ABI, ECDSA rejection vectors and wolfSSL AES-GCM checks.

Raw samples, build manifests, the baseline support patch and both comparisons
are in [bench/baselines/2026-11-01-p256-reduction](bench/baselines/2026-11-01-p256-reduction).
The suite now includes **22 native cases and 24 integrated engine/phase rows**;
[bench/README.md](bench/README.md#field-arithmetic-and-reduction-comparison)
defines the raw-field workloads and units.

## Public P-256 double-scalar generator table and mixed additions

The native verification operation `u1*G + u2*Q` now recognizes a generator
operand in either position and uses a generated affine table of **G, 3G, ...
15G** in Montgomery form. This avoids rebuilding that operand's odd-multiple
table on each call. Signed width-5 digits use a complete public-data mixed
addition routine, including equal/opposite and infinity cases. Other operands
retain the existing runtime Jacobian table and complete Jacobian addition.
The private-scalar comb path and constant-time selection remain unchanged.

A fresh baseline uses `a51a749` arithmetic with two added generator-specific
benchmark workloads. Its extracted native image has the same SHA-256 as the
committed **31,728-byte** image. Baseline and candidate share wolfSSL 5.9.4,
the fast hex parser, profiling, compiler/flags, emulator binary, ROM/session,
and **100 MIPS** setting. The benchmark PRCs differ only in `armc:1`; all
benchmark code and other resources are identical. The original `p256_mul2add`
case uses 3G and 5G, so retaining it alone would miss generator dispatch.

Five-sample medians from the supplied Frankenpilot / Tungsten E3 session:

| Operation | Baseline | Optimized | Repeat | Less elapsed time |
| --- | ---: | ---: | ---: | ---: |
| Native `u1*G + u2*(5G)` | 92.5 ms | 87.5 ms | 87.5 ms | 5.4% |
| Native `u1*(3G) + u2*G` | 92.5 ms | 85 ms | 85 ms | 8.1% |
| Native `u1*(3G) + u2*(5G)` | 92.5 ms | 92.5 ms | 92.5 ms | 0% |
| TLS 1.2 complete ECDSA verification | 120 ms | 110 ms | 110 ms | 8.3% |
| TLS 1.3 complete ECDSA verification | 120 ms | 110 ms | 110 ms | 8.3% |
| TLS 1.2/1.3 exclusive point phase | 100 ms | 90 ms | 90 ms | 10% |

Native generator cases use four operations per timed sample (2.5 ms effective
resolution). Full verification and its exclusive phases retain 10 ms clock
resolution: candidate verification samples are 110–120 ms, versus baseline
120 ms. Unrelated single-operation phase medians can move by one tick as phase
boundaries shift; these are not evidence of key-generation changes. Other
native workloads remain within timer quantization. These are instruction-
budgeted emulator results, not physical PXA270 cycle/cache measurements or
full network-handshake timings.

The native image grows to **33,340 bytes** (+1,612 / 5.1%), including the
512-byte affine table. It still fits one native resource. Full, modern and
TLS-1.3-only ARM PRCs, and the benchmark, contain exactly the same ARMv4T image
(SHA-256 `b12042281baa6eecf3472e0c5218a5222de2f7cf85620b01ed3b9cd5122e5cfd`).
There are no CPU-specific binaries or dispatch variants; the CPU allowlist,
byte-access request ABI and 68K fallback remain unchanged.

Project/profile/package checks pass. Independent Python affine arithmetic
checks **85 double-scalar cases**, covering every stored odd multiple, signed
digits, either generator operand, two generators, general points, zero scalars,
bit-256 carries, equal/opposite points, and recovery after intermediate
cancellation. Errors must preserve output. The tests run against host C and
the extracted image on both **TI925T and PXA270** CPU emulation, alongside
168 AES-GCM records, 69 inversions/maps, 64 scalar products, 432 order preparations
and 24 valid/tampered ECDSA cases with request alignment offsets 0–3. Cloudpilot
runs additionally pass real Palm OS native calls, both self-test result sizes,
and the integrated ECDSA/AES checks. Older physical Palm models are not booted
by these CPU tests; their instruction compatibility is checked separately.

Raw samples, manifests and both comparisons are in
[bench/baselines/2026-11-01-p256-mul2add](bench/baselines/2026-11-01-p256-mul2add).
The suite now has **19 native cases plus 24 integrated engine/verification
rows**. [bench/README.md](bench/README.md#generator-table-comparison) describes
the workload additions and baseline. Non-generator table normalization remains
a separate experiment: it would add an inversion whose cost must be measured
against the saved additions.

## 16-bit hex import, phase profiling, and wolfSSL 5.9.4

The dependency was pinned to wolfSSL **5.9.2** (`ac01707`). It is now pinned to
**5.9.4**, commit `3c5eead44904df64e6a5a1f4ebdce377d35a849a`, the latest
stable release listed by [wolfSSL](https://www.wolfssl.com/products/wolfssl/)
on November 1, 2026. Its [release notes](https://github.com/wolfSSL/wolfssl/releases/tag/v5.9.4-stable)
include certificate-verification fixes. The Palm patches were ported and applied
to the new tag; native AES dispatch now follows upstream's argument, tag-size
and key-state checks. The 16-bit hex fast path is still absent upstream.

`mp_read_radix(..., 16)` now packs four hex digits directly into each 16-bit
limb instead of multiplying/adding the accumulating integer for every digit.
It preserves sign, negative-zero normalization, mixed case, arbitrary leading
zeros, trailing whitespace, invalid-input and capacity handling. Other radices
and upstream's 32/64-bit paths retain their implementations. The same fast path
is compiled for both the 68K library and the 68K control layer in the ARM PRC.

The self-test exposes eight exclusive verification phases through an optional
188-byte result on the existing trap, while retaining the original 52-byte
caller ABI. The benchmark checks both sizes. Nested hex parsing is charged to
`hex`, and excluded from its `curve` / `range` parents. Phase entry counts
identify calls too short to occupy a tick. Each sample must have balanced
scopes and phase times summing exactly to its positive verification total.
Profiling is active only around that self-test call; normal TLS calls take
inactive checks without clock reads. DER-signature and changed-message rejection
checks remain outside the timer. Untimed wolfSSL AES-GCM known-answer,
authentication-failure and invalid-tag-size checks validate the upgraded bridge.

Five-sample medians, **100 MIPS cp-uarm**, same supplied Frankenpilot / Tungsten
E3 session, same 100 Hz clock and **31,728-byte ARMv4T native image**:

| Integrated wolfSSL operation | 5.9.4 generic hex | 5.9.4 fast hex | Less elapsed time |
| --- | ---: | ---: | ---: |
| TLS 1.2 ECDSA verification | 220 ms | 120 ms | 45.5% |
| TLS 1.3 ECDSA verification | 220 ms | 120 ms | 45.5% |
| TLS 1.2 public-key generation | 130 ms | 50 ms | 61.5% |
| TLS 1.3 public-key generation | 130 ms | 40 ms | 69.2% |
| TLS 1.2/1.3 shared-secret calculation | 160 ms | 120 ms | 25.0% |

A second five-sample optimized run reproduces every integrated median in this
table. Its hex phase medians swap between 0 and 10 ms across the two protocols,
consistent with 10 ms quantization.

Both comparison builds use the same 5.9.4 dependency patch stack and profiling.
`PALM_TLS_FAST_HEX=0` disables only the fast parser for the baseline; default
bootstrap restores it. The optimized runner additionally checks the legacy
self-test ABI; the optimized library adds the AES regression checks after
recorded ECC operations. These extra validations are outside reported timings.
The earlier unprofiled 5.9.2 library also measured 220 ms verification; it is
retained as an upgrade reference, not the parser-isolation baseline.

Before optimization, seven hex imports per verification account for a median
100–110 ms; afterward their combined measured time is 0–10 ms. Point arithmetic
accounts for about 100–110 ms and is now the dominant phase. A zero phase value
means below clock resolution, not free work. Individual phase medians need not
sum to the median total. Native primitive results remain unchanged within timer
quantization, as expected from the identical native image. All timings include
profiling overhead and are instruction-budgeted emulator results, not physical
PXA270 cache/pipeline measurements or complete TLS handshake timings.

All PRC profiles/package checks, 16,125 differential cases against the real TFM
generic parser with 16-bit limbs, profiler state tests and project checks pass.
The unchanged extracted native image passes independent crypto oracles on both
TI925T and PXA270 CPU emulation. Palm OS execution verifies the actual 16-bit
integer ABI, positive/tampered ECDSA signatures and the AES wrapper tests.
There is still **one ARM PRC per existing protocol profile**, with the same
CPU allowlist, ARMv4T baseline and 68K fallback. No CPU-specific variants were
introduced. These runs do not establish physical-device performance or exercise
network handshakes / full certificate chains.

Raw samples, version/build manifests and comparisons are in
[bench/baselines/2026-11-01-hex-import](bench/baselines/2026-11-01-hex-import).
Reproduction commands are in [bench/README.md](bench/README.md#hex-import-comparison-and-verification-profiles).
The next measured ECC target is the public double-scalar point operation;
separately profile native AES rounds if download throughput is the priority.

## ECDSA order arithmetic follow-up

The compatibility/GHASH/field-inversion work below was committed as
`4c8eb10`. A fresh, clean baseline from that commit was measured before
changing verification arithmetic. The updated library still uses **one
ARMv4T image and one ARM PRC per existing protocol profile**, with the same
CPU allowlist, 68K fallback, byte-safe request ABI and `-Os` default.

`s^-1 mod n`, `e*s^-1 mod n` and `r*s^-1 mod n` now execute together in one
native call. A binary extended-GCD inverse uses public signature data only;
three 8-limb Montgomery multiplications convert its result and produce the
normal-domain scalars. The reducer uses the group order's own constants,
not the field-prime constants. This path does not handle signing nonces or
private-key operations; the secret-scalar paths remain unchanged.

The final `x mod n` replaces generic division with a bounded 68K compare/copy
or subtraction, avoiding an extra native crossing. A 256-bit input is below
`2*n`, so at most one subtraction is necessary. The native bridge handles
wolfSSL's aliased digest/scalar buffers, rejects unsupported inputs before
writing output integers, and propagates native execution errors. The pinned
wolfSSL patch keeps DER parsing, hash truncation, signature range checks,
public-key handling and final comparison in their existing paths. Fault-check
builds (`WOLFSSL_CHECK_VER_FAULTS`) retain the old order-arithmetic path.

### Integrated benchmark

Same Apple Clang 21.0.0, ARMv4T/ARM7TDMI `-Os`, supplied Frankenpilot/E3
session, native `cp-uarm` binary, 100 MIPS setting and five samples per case:

| Case | Before | After | Change |
| --- | ---: | ---: | ---: |
| TLS 1.2 ECDSA verification | 300 ms | 220 ms | 26.7% less time |
| TLS 1.3 ECDSA verification | 300 ms | 220 ms | 26.7% less time |
| Native P-256 double-scalar operation | 92.5 ms | 92.5 ms | Unchanged |
| AES-GCM, 16 KiB encrypt/decrypt | 60 ms | 60 ms | Unchanged |
| Native image | 29,568 bytes | 31,728 bytes | +2,160 bytes / +7.3% |

A second independent run of the same optimized PRCs again measured 220 ms
for both verification phases in all five samples. Its raw results are saved
alongside the first run.

The verification rows time the complete positive wolfSSL verification call,
not just the native order command. They retain 10 ms Palm tick resolution.
Raw samples, manifests and comparisons are saved under
[bench/baselines/2026-11-01-ecdsa-order](bench/baselines/2026-11-01-ecdsa-order).
This does not establish an end-to-end network handshake speedup or physical
PXA270 timings; parsing/setup and other TLS work remain outside this change.

### Correctness and compatibility

The added native command passes 432 independent boundary/random inverse and
product cases, including every power-of-two denominator, `s=n-1`, maximum
digests, reduction at/above `n`, and all four alignment offsets. Eight invalid
signature-scalar pairs are rejected without touching output. Twenty-four
valid/tampered ECDSA math cases check scalar preparation followed by the
existing native double-scalar operation. Python big-integer and affine
arithmetic provide independent expected results.

These run on host C and the exact extracted ARM image under TI925T and PXA270
CPU models, alongside the existing AES-GCM/P-256 tests and negative ISA probe.
The startup KAT checks the new command with `e=2^256-1,r=n-1,s=2`; failure
disables native hooks. The real library self-test also rejects a changed hash
and changed DER signature after its timed positive vector. Fresh-source patch
application, all library profiles, native image attributes and project checks
pass. No processor-specific download or public library ABI change is required.

## Implemented: compatibility, GHASH and inversion

The current build keeps **one ARM implementation in one ARM PRC per existing
protocol profile**. Its native image targets **ARMv4T / ARM7TDMI**, covering
older TI925/ARM925T cores as well as ARM926EJ-S and XScale. The 68K loader checks
the SDK CPU model before making any native call; unknown/older models retain
the 68K implementation. The packager rejects compiler attributes requiring a
newer ISA or floating-point/coprocessor instructions. Self-tests are no longer
being used as a potentially unsafe instruction-set probe.

GHASH now operates on four 32-bit words. A direct four-bit polynomial reduction
replaces repeated byte shifts, and each native call decodes the existing
byte-oriented persistent table into aligned local words. The shared request
format and 512-byte chunk size are unchanged; unaligned requests remain safe.

Field inversion uses a fixed addition chain: **255 squarings and 12 field
multiplications**, replacing 256 and 128. The schedule is independent of the
field value and preserves zero and aliasing behavior. Its Go-derived schedule
is attributed in [THIRD_PARTY.md](../THIRD_PARTY.md), with the BSD license
included in binary artifact packages.

### Staged measurements

All three stages below use the **same ARMv4T target, `-Os`, Apple Clang 21.0.0,
100 MIPS emulator binary, supplied Frankenpilot/E3 session and five samples per
case**. This isolates arithmetic changes from the compatibility fix.

| Case | Compatible baseline | GHASH only | GHASH + inversion | Final reduction |
| --- | ---: | ---: | ---: | ---: |
| AES-GCM encrypt, 16 KiB | 280 ms | 60 ms | 60 ms | 78.6% |
| AES-GCM decrypt, 16 KiB | 280 ms | 60 ms | 60 ms | 78.6% |
| AES-GCM encrypt, 512 bytes | 9.375 ms | 2.109 ms | 2.109 ms | 77.5% |
| P-256 affine map | 8.438 ms | 8.438 ms | 6.250 ms | 25.9% |
| P-256 fixed-base, affine | 35.00 ms | 35.00 ms | 33.75 ms | 3.6% |
| P-256 general point, affine | 110 ms | 110 ms | 105 ms | 4.5% |
| P-256 double-scalar | 95.0 ms | 95.0 ms | 92.5 ms | 2.6% |
| Native image bytes | 29,028 | 29,360 | 29,568 | +540 bytes / +1.9% |

Large-record protection improves from about **57 to 267 KiB/s (4.67x)** in the
emulator. End-to-end HTTP/TLS throughput has not been measured. The public
TLS engine self-test phases remain around 130–140/160/300 ms for key generation,
shared secret and verification; most inversion savings are smaller than their
single-operation 10 ms tick granularity. Do not claim a precise handshake speedup
from those rows. Native cases batch operations to reduce timer quantization.

The compatibility-only stage is essentially unchanged from the original ARMv5TE
baseline at this measurement resolution. Raw samples, binary/compiler/session
hashes and staged comparisons are in
[bench/baselines/2026-11-01-armv4t](bench/baselines/2026-11-01-armv4t).

### Validation and limits

The host and the exact extracted ARM image pass independent oracles for
**168 AES-GCM encrypt/decrypt records, 69 inversions/maps, 64 fixed/general
scalar products and eight double-scalar products**, plus zero/infinity cases.
Tests cover partial blocks, chunk boundaries, AAD lengths through 516 bytes,
random keys/nonces/points and request alignment offsets 0–3. AES answers come
from Node/OpenSSL; P-256 answers use independent Python integer/affine arithmetic.

The same native image passes on Unicorn's **TI925T and PXA270 CPU models**.
A negative instruction probe verifies that `CLZ` traps on TI925T and executes on
PXA270. All library profiles/package checks, CPU allowlist tests, ISA rejection
tests and project checks pass. Cloudpilot runs separately validate real
`PceNativeCall` and TLS 1.2/1.3 engine self-tests. The generated benchmark and
library contain the same single native image.

CPU-model execution validates instruction compatibility and results; it is not
a full Palm OS test on an older TI device. Physical Palm measurements remain
necessary for real cache/pipeline/memory behavior. The release default stays
`-Os`; no processor-specific backend, new public ABI or extra CPU PRC was added.

The next useful experiments after that stage were AES-round profiling, ECDSA's
68K order arithmetic (now implemented above), and measured architecture-crossing/copy costs. These should retain
the ARMv4T baseline and be evaluated individually with the same suite.

## Historical review before these changes

The sections below record the initial ARMv5TE review and compiler experiment.
Its GHASH and inversion recommendations have now been implemented above.

The hybrid boundary is already in the right place for P-256 point operations,
SHA-256 compression and AES-GCM records. Another broad native port should wait
until measurements identify the remaining costs. The added benchmark suite
provides that baseline and already demonstrates a useful compiler tradeoff.

## Measured baseline and compiler experiment

These are five-sample medians from native `cp-uarm` at **100 MIPS**, using the
same supplied `session_os5.img` and emulator binary. This session reports
**Dmitry's Frankenpilot / Tungsten E3, January 12, 2025 ROM**. These are not
the older stock E2 measurements in `ARM.md`. Native code was built with
**Apple Clang 21.0.0 (clang-2100.4.1.1)**, targeting ARMv5TE / ARM926EJ-S.
The only native-code change in this experiment is `-Os` versus `-O2`.

| Case | `-Os` | `-O2` | Less elapsed time |
| --- | ---: | ---: | ---: |
| P-256 fixed-base, affine | 36.25 ms | 20.63 ms | 43.1% |
| P-256 general point, affine | 110 ms | 62.5 ms | 43.2% |
| P-256 Jacobian-to-affine map | 8.44 ms | 5.47 ms | 35.2% |
| P-256 public double-scalar operation | 95 ms | 55 ms | 42.1% |
| SHA-256, eight compression blocks | 332 us | 303 us | 8.8% |
| AES-GCM, 16 KiB encrypt | 280 ms | 240 ms | 14.3% |
| AES-GCM, 16 KiB decrypt | 280 ms | 240 ms | 14.3% |
| TLS 1.2/1.3 shared-secret self-test | 160 ms | 120 ms | 25.0% |
| TLS 1.2/1.3 ECDSA verification self-test | 300 ms | 260 ms | 13.3% |

Native image size increases from **28,944 to 59,104 bytes** (+104%). Keep
`-Os` as the default for now: `-O2` offers real improvements in this emulator,
but consumes most of the single-resource size budget and has not been measured
on physical hardware. The complete raw samples and manifests are in
[bench/baselines/2026-11-01](bench/baselines/2026-11-01).

The benchmark app uses real `PceNativeCall` transitions, checks outputs after
every batch and stops on any error. The engine rows call the existing public
library self-test, including wolfSSL and the production bridge. Engine rows
retain the existing single-operation Palm tick quantization; the native rows
batch operations to improve resolution. The emulator is instruction-budgeted,
not a model of physical caches, memory wait states or pipeline timing.

## Findings and recommended order

1. **Compiler experiments previously could silently use stale native code.**
   [`library/Makefile`](Makefile) did not make `armlet.o` depend on
   `ARM_OPT_FLAGS`, `ARM_CPU_FLAGS`, or compiler selection. Changing a flag could
   leave the prior image in place. This is fixed with a content-sensitive build
   configuration stamp, plus a Makefile dependency. Benchmark runs freeze copies
   of both PRCs before installation and verify that they contain identical ARM
   images, so later builds cannot change an in-progress run's inputs.

2. **Record protection is close to its measured floor.**
   Rounds 6–10 took AES-GCM on 16 KiB records from 22500 to 17500 us and ChaCha
   from 4687.5 to 4062.5 us. [`GhashBlock`](arm/multiply.c) is now fully
   unrolled with a register-resident 128-bit accumulator and a 4-bit table, and
   accounts for roughly 49% of GCM at about 814 instructions per block. AES is
   about 66 instructions per round, Poly1305 about 115 instructions per block,
   and SHA-256 about 2373 instructions per block; measured micro-variants
   (flat GHASH table, reloaded multiplicands, extra unrolling) changed results
   by about 1% or less. A 16 KiB record still requires 34 native calls
   (START, 32 UPDATEs, FINAL). Real transfer throughput is not established by
   these rows: a 1 MiB download in the emulator is paced by the emulated NetLib
   path, not by record protection, so treat the native rows as kernel cost.

3. **ECDSA order arithmetic is already native; the handshake signature phase
   is now the top warm-handshake cost.**
   `s^-1 mod n`, `e*s^-1 mod n` and `r*s^-1 mod n` execute in one native call
   (see [2026-11-01-ecdsa-order](bench/baselines/2026-11-01-ecdsa-order)),
   which took the self-test TLS 1.2/1.3 verification rows from 300 to 220 ms.
   In a real TLS 1.3 handshake the exclusive signature phase is still **80–90
   ms**, while the direct `wc_ecc_verify_hash` benchmark row is about 40 ms.
   The gap is not explained by the instrumented verify sub-phases (point 20–30
   ms, DER signature decode 10 ms, order arithmetic 0–10 ms); profile the
   certificate-key import and `ConfirmSignature` wrapper before changing the
   native bridge.

4. **Field inversion already uses a fixed addition chain.**
   [`FeInverse`](arm/multiply.c) now follows Go's `p256Inverse` schedule:
   255 squarings and 12 multiplications for `p-2`, independent of the field
   value. The earlier claim of 256 squarings and 128 multiplications was
   stale. The remaining P-256 cost is [`FeMultiply`](arm/multiply.c) at about
   568 instructions with 175 stack accesses; forcing operand reloads measured
   about 0.8% worse, so further gains need a different algorithm or
   hand-written assembly rather than compiler coaxing.

5. **Real handshake profiles shift the next targets to trust setup and P-256.**
   A local TLS 1.3 fixture (ECDSA P-256, SHA-256, 8-certificate PEM bundle) at
   100 MIPS measures **330 ms** for a cold full handshake, **210 ms** with a
   reused context, and **110 ms** resumed. Exclusive phases for the warm full
   handshake are signature 80–90 ms, key agreement 40–50 ms (import ~10,
   multiply ~30), key share 30 ms, certificate 20 ms and KDF 20 ms. A cold
   handshake additionally spends **120 ms in trust setup**, split into about
   70 ms PEM-to-DER conversion and 40–50 ms certificate decode. The context
   cache removes that cost only for repeated connections to the same host, so
   the next structural candidates are a CA store reused across host contexts,
   converting PEM anchors to DER at install time, and X25519 key agreement to
   replace the two P-256 ECDHE phases. Raw samples are in
   [2026-11-17-arm-handshake-profile](bench/baselines/2026-11-17-arm-handshake-profile).

6. **Separate cold startup from steady-state work.**
   [`LoadEngine`](src/tls_loader.c) times resource allocation/relocation **and**
   engine initialization, ARM known-answer tests and key decoding. Its `loadTicks`
   is not pure loader overhead. Protocol switching in the self-test deliberately
   reloads engines; real repeated requests can reuse the existing engine and
   session cache. Keep cold load, warm handshake, resumed handshake and transfer
   timings separate. Certificate parsing, RSA, networking and output storage
   remain candidates only after real-request phase measurements identify them.

## Real TLS 1.3 handshake profile

[`run-handshake.py`](bench/run-handshake.py) runs a real TLS 1.3 handshake
against a local OpenSSL fixture and records exclusive library phases. The
2026-11-17 run (ECDSA P-256, SHA-256, 8-certificate PEM bundle, 100 MIPS, five
samples, reproduced in a second run) measured:

| Case | Handshake | Load |
| --- | ---: | ---: |
| cold, fresh context | 330 ms | 80 ms |
| warm, reused context | 210 ms | 0 ms |
| resumed, reused context | 110 ms | 0 ms |
| cold, no context reuse | 330 ms | 80 ms |
| resumed, no context reuse | 230 ms | 0 ms |

Exclusive phases for the warm full handshake: signature **80–90 ms**, key
agreement **40–50 ms**, key share **30 ms**, certificate 20 ms, KDF 20 ms. A
cold handshake adds **120 ms of trust setup** (about 70 ms PEM-to-DER and
40–50 ms certificate decode). ECDHE detail is import 10 ms and variable-base
multiply 30 ms; load detail is copy 10 ms, relocate 40–50 ms, native 20 ms and
qualify 10 ms.

Raw samples, the server-side connection log and both runs are in
[2026-11-17-arm-handshake-profile](bench/baselines/2026-11-17-arm-handshake-profile).
Palm ticks are 10 ms, so only the 80–120 ms phases support confident
comparisons. These are emulator instruction-budget measurements, not physical
device timings.

## Benchmark coverage and validation

The suite measures 17 native workloads: two multiplication sizes; fixed/general
P-256, raw output, mapping and double-scalar addition; one/eight-block SHA-256;
and four AES-GCM record sizes in each direction. Palm runs additionally record
eight engine phases for each of five self-test samples when a full or modern
ARM library is installed. AES-GCM expected outputs come from Node's independent
OpenSSL implementation. All large benchmark buffers live on Palm's heap.

Both historical compiler variants built and passed all library profile/PRC checks and the
existing native math tests. Both benchmark PRCs completed successfully in the
emulator, including TLS 1.2/1.3 self-tests. The project checks, host benchmark
and benchmark-tooling tests also passed. At that initial benchmarking stage,
no cryptographic algorithm or public library ABI was changed.

See [bench/README.md](bench/README.md) for commands, methodology, CSV comparison
and physical-device instructions. Next experiments should change one kernel at
a time, retain the raw samples and source diff, and confirm promising changes
on an ARM Palm before selecting release defaults.
