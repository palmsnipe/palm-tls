# AES-GCM and private P-256 on the Palm m515

CloudpilotEmu ran Palm OS 4.1 at 1× DragonBall speed. Both builds used
the same starting session, benchmark app, eight trust anchors and local
OpenSSL server. These are emulator measurements. The Palm clock ticks
every 10 ms.

## Full TLS handshakes

| Protocol and cache state | Opens per build | `b44b157` median | Candidate median | Time saved |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.2, P-256, cold | 6 | 7,420 ms | 7,200 ms | 3.0% |
| TLS 1.2, P-256, repeat | 6 | 5,560 ms | 5,335 ms | 4.0% |
| TLS 1.3, X25519, cold | 10 | 6,730 ms | 6,475 ms | 3.8% |
| TLS 1.3, X25519, repeat | 10 | 3,630 ms | 3,360 ms | 7.4% |

The timer covers engine load and handshake after TCP connect. Each cold
open follows a purge. Repeat opens keep the engine loaded. TLS 1.2 rebuilds
its trust context, while TLS 1.3 reuses it. All 64 successful connections
negotiated AES-128-GCM, verified the server identity, performed a fresh key
exchange and exchanged encrypted application data. The four runs also
rejected four wrong hostnames and four untrusted issuers on TLS 1.3.

The largest TLS 1.3 change was record processing. On repeat opens the
median time for the five handshake record calls fell from 320 to 55 ms.
The four record calls during the subsequent request and response fell
from 240 to 45 ms. This second interval is excluded from the open times
above. X25519 agreement stayed at 1,560 ms, and signature verification
moved from 920 to 915 ms. The phases have independent medians.

[Individual timings](samples.csv) · [Medians and ranges](summary.csv) ·
[Time by phase](comparison.csv) · [Server checks](connections.csv) ·
[Builds and fixtures](provenance.json)

## AES-GCM records

| AES-128-GCM, 1 KiB payload | `b44b157` | Candidate | Throughput gain |
| --- | ---: | ---: | ---: |
| Encrypt and authenticate | 2.48 KiB/s | 15.00 KiB/s | 6.05× |
| Decrypt and verify | 2.38 KiB/s | 12.00 KiB/s | 5.04× |

The [offline app](record-bench.c) links the production TLS 1.3 wolfSSL
archive. It times five batches of six records per direction with one
prepared key, 30 distinct 12-byte nonces, five bytes of associated data
and 16-byte tags. Median batch time fell from 2,420 to 400 ms for encryption
and from 2,520 to 500 ms for decryption. The app checks every output and
rejects five modified tags per build outside the timer. Throughput excludes
key setup, TLS framing and network I/O.
[Batch timings](record-samples.csv) · [App and archive hashes](record-provenance.json)

The 68K TLS 1.2 and TLS 1.3 builds now keep the GHASH accumulator in
four 32-bit registers. The loop reads the hash key one byte at a time
and uses shifts through the extend bit plus masked XORs. It needs no
lookup table. A word-aligned 16-byte copy of the multiplicand allows
longword loads even when the caller's buffer starts at an odd address.

On each linked engine, the median instruction count per GHASH product
over 32 input pairs fell from 28,077 (range 27,033–29,208) to 2,809
on every pair. The 16 trace fixtures produced 14 distinct baseline traces
and one candidate trace. The checks compare ordered instruction addresses
and data accesses. They cover the tested inputs and do not establish
constant-time execution of the complete cipher.

## Private P-256 operations

| Operation | `b44b157` median | Candidate median | Time saved | Linked instructions before → after |
| --- | ---: | ---: | ---: | ---: |
| Public-key generation | 870 ms | 780 ms | 10.3% | 2,805,994 → 2,260,801 |
| Shared-secret computation | 2,230 ms | 2,120 ms | 4.9% | 6,627,639 → 6,098,848 |

The offline [key-exchange app](../../key-exchange.c) checks five blinded
fixtures per operation. Key generation includes encoding the public key.
Both native X25519 controls kept their medians of 480 ms for generation
and 1,560 ms for agreement. The linked counts come from one separate
blinded TLS 1.2 fixture. They exclude the app's public-key encoding.
[Guest samples](key-exchange.csv) · [Input hashes](key-exchange-provenance.json)

Both private table lookups visit every row and mask its X and Y coordinates
in 32-bit chunks. Private point doubling now uses the same projective
scale as public doubling, with a masked addition of the prime and a
257-bit shift for division by two. Capturing the carry adds two instructions
to each private field multiply, square, add and subtract. A complete
doubling still falls from 15,705 to 14,309 instructions.
[Field and doubling counts](p256-field.csv)

Peak stack relative to function entry rose from 1,142 to 1,148 bytes for
key generation and from 3,010 to 3,020 bytes for agreement on the linked
fixture. The Full 68K library grew from 646,925 to 647,489 bytes. Modern
grew by the same 564 bytes and TLS 1.3 Only by 282 bytes. The 68K TLS 1.1
engine and all resources of the four ARM libraries remained identical.
[Stack measurements](p256-stack.csv)

## Verification and reproduction

`make check` passed. Both linked engines passed 517 GHASH products and
76 AES-GCM vectors each, including in-place and misaligned buffers, lengths
up to 16 KiB, and rejection of altered tags, ciphertext and associated
data. The record oracle uses Node's OpenSSL implementation. The product
oracle uses independent Python arithmetic.

The P-256 field and point checks passed 9,412 TLS 1.2 and 10,509 TLS 1.3
cases, including all 80 table selections and 32 doublings across the
carry boundary. Each engine also passed 355 generator cases, 66 agreements,
six expected rejections, 222 double-scalar cases and the verification cache
checks. Instruction and data-address traces matched across four generator
fixtures and three agreement fixtures with a fixed peer. The TLS 1.3
engine also passed 4,669 X25519 field cases.

Build each revision with `make check` and save its Full 68K PRC,
`library/build/palm/68k/library{,-tls13}.elf` and
`.palm-tls/prefix/lib/libwolfssl-tls13.a` before switching builds.
Run the [m515 handshake comparison](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice with distinct output directories. Set `REUSE_FIXTURE` to the first
fixture directory for the second run and pool the individual samples.
For the offline [key-exchange comparison](../../README.md#dragonball-x25519-and-p-256-key-exchange),
use the 1× run from each build. The [record benchmark script](record-bench.py)
includes commands to build both offline apps from the saved wolfSSL
archives, run them with the same 1× session and validate their databases.

From the repository root, use Python with Unicorn, the cross-toolchain's
`m68k-none-elf-nm` in `NM` and the saved baseline ELF directory in `BASE`.
The [stack profiler](../2026-12-09-dragonball-private-p256/profile-stack.py)
takes `ELF NM --build LABEL` for each build.

```sh
for name in library.elf library-tls13.elf; do
  elf=library/build/palm/68k/$name
  for test in aes_gcm p256_field; do
    python3 "library/tests/${test}_68k_test.py" "$elf" "$NM" --baseline "$BASE/$name"
  done
  for test in p256_fixed p256_variable p256_verify; do
    python3 "library/tests/${test}_68k_test.py" "$elf" "$NM"
  done
done
python3 library/tests/x25519_field_68k_test.py library/build/palm/68k/library-tls13.elf "$NM"
```
