# ARM record throughput on the Tungsten E2 and Palm TX

The ARMv4T ChaCha20 implementation reduces a 64-byte block from
982 to 849 executed instructions. The native image shrinks from 64,108 to
60,908 bytes. The baseline is commit `705643b`. Both images were built with
Apple Clang 21.0.0 (clang-2100.4.1.1) and the production `-Os` flags.
Adding `-mtune=xscale` to the baseline produced a byte-identical native
image. In both the library and benchmark PRCs, only the native code resource
changed between builds. [Build, emulator and session hashes](offline-metadata.json)

The old compiler-generated rounds emitted 135 single-word stack loads and
135 single-word stack stores per block. The new loop keeps twelve state
words in registers throughout all ten double-rounds. It processes two
independent quarters together so an arithmetic result can reach the barrel
shifter before use. Both Intel manuals describe the extra cycle for an
immediately consumed shifted operand. [PXA255 XScale manual, Appendix A.5.2](https://www.dpeddi.com/_media/en:phones_handhelds:pxa-user-manual.pdf#page=194) · [PXA27x optimization guide, §4.3.1.6](https://datasheet.datasheetarchive.com/originals/library/Datasheet-040/DSA00103380.pdf#page=63)

## ChaCha20-Poly1305 sealing

Unicorn produced the same counts on the PXA255 and PXA270 models. These
are complete native seals with 13 bytes of AAD. At a one-byte offset, a
16 KiB record went from 489,257 to 455,076 instructions (7.0%). The portable
record alignment path remains relevant for real TLS buffers.
[Counts by alignment and CPU](record-instructions.csv)

| Aligned record | Baseline instructions | Candidate instructions | Reduction |
| ---: | ---: | ---: | ---: |
| 16 B | 3,670 | 3,404 | 7.2% |
| 512 B | 14,600 | 13,403 | 8.2% |
| 4 KiB | 99,944 | 91,299 | 8.6% |
| 16 KiB | 392,552 | 358,371 | 8.7% |

CloudpilotEmu ran two fresh sessions per build and board at 100 MIPS. Each
entry below is a run's median in microseconds per record across five timed
batches on the 100 Hz Palm clock. A range gives the two different run
medians. Some unrelated TX benchmark rows also varied across runs. Hardware
cache behavior, pipeline stalls and elapsed time need physical-device
measurement. [Raw Palm samples and iteration counts](offline-samples.csv)

| Record | E2 baseline | E2 candidate | TX baseline | TX candidate |
| ---: | ---: | ---: | ---: | ---: |
| 16 B | 190.43 | 185.55 | 185.55 | 185.55 |
| 512 B | 292.97 | 283.20 | 292.97–302.73 | 283.20 |
| 4 KiB | 1,171.88 | 1,054.69 | 1,132.81–1,250.00 | 1,054.69 |
| 16 KiB | 4,062.50 | 3,750.00 | 4,531.25–4,687.50 | 3,750.00 |

The TLS 1.3 fixture confirmed P-256, ChaCha20-Poly1305, one ClientHello,
and the expected full or resumed sessions. On each board five opens per
case and build gave warm full and resumed medians of 120 ms and 90 ms.
Cold medians were 230 → 240 ms on E2 and 240 → 240 ms on TX. The E2 cold
ranges both spanned 230–250 ms. The record throughput improvement did
not produce a measurable handshake improvement. [Unprofiled handshake samples](handshake-samples.csv)

## Other trials against the same baseline

* **AES-GCM.** Processing two GHASH nibbles per step saved 10.9% of the
  complete native instruction count for a 16 KiB AES-128-GCM seal and 9.1%
  for AES-256-GCM. Across ten samples per build, median 16 KiB AES-128
  encryption time fell from 22.81 to 20.63 ms on E2 and from 26.88 to
  23.13 ms on TX. The image shrank by 2,448 bytes. The deepest observed
  native stack access grew from 532 to 756 bytes. Check available stack in
  the smallest supported Palm caller before adopting it. The host and all
  three emulated ARM models passed 336 AES oracle cases each. A further
  experiment would pass the AES record buffers to one native call. The
  current bridge copies each 512-byte chunk in and out and makes 34 calls
  for 16 KiB. [Palm timing samples](ghash-samples.csv) · [Isolated patch](ghash.patch) · [Instruction counts and hashes](ghash-instructions.csv)
* **P-256 key exchange.** A full table scan using conditional register
  moves reduced the median mapped fixed-base operation from 467,138 to
  448,779 instructions (3.9%) and variable-base agreement from 1,402,945
  to 1,383,617 (1.4%) over three scalars on both XScale models. In three
  fresh sessions per board and build, warm and resumed handshake medians
  stayed the same. The TX cold median moved from 240 to 230 ms, with the
  same 230–260 ms range and a 1.3 ms difference in means. The E2 cold
  median stayed at 230 ms. The image shrank by 264 bytes. The private-scalar
  control-flow and address trace checks and all three CPU oracles passed.
  [Handshake samples](p256-handshake-samples.csv) · [Isolated patch](p256-selector.patch)
* **Cold opens.** The last detailed E2/TX profile found about 53 ms of
  trust setup and 39–40 ms of engine loading per cold open with eight roots.
  For startup latency, certificate decoding and loading are larger targets
  than symmetric record processing. [Cold phase profile](../2026-11-21-arm-xscale-startup/README.md)

## Reproduction

Build the baseline and candidate separately. Save each
`library/build/palm/armc0001.bin` as a separate file. From a Python
environment with the pinned Unicorn dependency, pass both files to the
counter. It checks every ciphertext and authentication tag against Node's
OpenSSL implementation.

```sh
make -C library test benchmark-palm
python3 library/bench/baselines/2026-12-03-arm-xscale/count-records.py baseline.bin candidate.bin
```

Run `make check` and `make -C library test-arm` for the host and extracted
image oracles. The ChaCha suite checks 99 valid and tampered records,
including empty and partial blocks and all four request alignments. For
Palm timings, use the same saved device session and a matched benchmark
and library PRC on each side. The TX test harness allowed the PACE and SD
remount startup diagnostics from the supplied session during readiness.
[Benchmark and physical-device instructions](../../README.md)
