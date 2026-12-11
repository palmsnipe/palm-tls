# Binary integer export on ARM devices

The baseline is `fe8e778`, the direct binary import change. The candidate
also writes minimal-length unsigned magnitudes directly from wolfSSL's
16-bit digits. This speeds up the 68K code that runs under PACE on ARM
devices. The native ARM image stayed identical.

## TLS 1.3 session opens

Mean time in milliseconds after TCP connected through handshake completion
on CloudpilotEmu at 100 MIPS. Each mean covers 50 opens per board and build.
Cold opens include engine loading and trust setup. Warm opens perform a
full handshake with the engine loaded. Physical device timings remain
unmeasured.

| Open | Tungsten E2 (PXA255) | Time saved | Palm TX (PXA270) | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Cold | 227.4 → 221.2 | 2.7% | 230.8 → 223.0 | 3.4% |
| Warm | 131.6 → 122.8 | 6.7% | 131.2 → 124.2 | 5.3% |
| Resumed | 83.2 → 75.2 | 9.6% | 83.6 → 74.2 | 11.2% |

Each 50-open group includes 15 opens for each RSA-2048 chain, 15 for
the P-256-only chain and five for the RSA-4096 chain. The following
breakdown shows warm means in milliseconds for each issuer and server key.

| Issuer / server key | E2 | TX |
| --- | ---: | ---: |
| RSA-2048 / P-256 | 133.3 → 124.7 | 131.3 → 125.3 |
| RSA-2048 / RSA-2048 | 138.7 → 130.7 | 139.3 → 132.0 |
| RSA-4096 / P-256 | 162.0 → 152.0 | 162.0 → 154.0 |
| P-256 / P-256 | 112.7 → 103.3 | 112.7 → 105.3 |

The guest clock advances in 10 ms ticks. Individual timings overlap and
some medians stayed unchanged. Across all 24 combinations of board, chain
and session type the mean fell by 4.0–10.7 ms. For the three chains with
three runs per build, each candidate run's five-open mean was lower than
all three baseline run means for the same board, chain and session type.
The smaller RSA-4096 sample has only one run per build and board.

The 300 baseline observations came from the [integer import study](../2026-12-10-arm-import).
Their guest results and server log hashes were rechecked. The 300 candidate
opens used the same unprofiled Full ARM client, fixtures and board images.
The builds were measured in separate batches. Each emulator session ran
five cold, warm and resumed sets. All used eight trust anchors,
`TLS_AES_256_GCM_SHA384` and a P-256 key share, including on resumption.

All 600 opens passed. The client verified trust, hostname and the application
exchange. The server recorded one ClientHello, the expected key share and
cipher, 280 ECDSA and 120 RSA-PSS handshake signatures and 200 resumptions.
Application I/O and session close were outside the timer.

[Samples](handshake-samples.csv) · [Means, medians and ranges](handshake-summary.csv) ·
[Comparisons](handshake-comparison.csv) · [Builds and fixtures](handshake-metadata.json)

## Export cost

The original `fp_to_unsigned_bin` allocated a copy, divided it by 256
for each output byte and reversed the result. The direct path skips
redundant high zeros, emits the significant part of the top digit, then
writes the remaining digits high byte first. It works with odd output
addresses. The ECDH shared secret and both public coordinates use this
exporter. Output that may overlap active digits retains the original copy
path. RSA's fixed-length constant-time exporter is unchanged.

The [linked probe](count-export.py) runs the 68K code in each ARM engine
under Unicorn. A bounded test heap supplies allocation and free calls.
Counts exclude Palm allocator internals, PACE translation and device timing.
These TLS 1.3 results use separate buffers. The larger sizes are synthetic
export tests and do not measure RSA verification.

| Output bytes | Guest instructions | Calls to shift by eight bits |
| ---: | ---: | ---: |
| 31 | 7,397 → 170 | 31 → 0 |
| 32 | 7,704 → 175 | 32 → 0 |
| 48 | 13,568 → 247 | 48 → 0 |
| 256 | 241,224 → 1,183 | 256 → 0 |
| 384 | 521,096 → 1,759 | 384 → 0 |
| 512 | 907,464 → 2,335 | 512 → 0 |

The direct path uses no temporary heap. The old copy requested 1,044
bytes in TLS 1.3 and Browser or 532 bytes in TLS 1.1 and TLS 1.2. The
deepest stack write in the probe fell from 102 to 12 bytes below the
entry stack pointer. [Measurements by engine and alignment](instructions.csv)

The Full ARM library grew from 702,707 to 703,051 bytes. Each engine
added 114 bytes and the PRC needed two more alignment bytes. All resources
in the standalone 68K libraries were identical.

The host test passed 2,910 comparisons covering both capacities, zero,
signs, noncanonical inputs, all output lengths, partial overlaps and
allocation failure. [Additional emulator checks](smoke-checks.json)
covered 30 successful Browser opens. With the last bit of the mixed
RSA-2048 certificate signature flipped, the Full ARM client on each
board rejected the certificate before sending application data.

## Reproduction

Run `make check` on `fe8e778` and save the four ELF files from
`library/build/palm/arm` in `baseline-arm/` and the Full ARM library
as `baseline.prc`. Run `make check` and `make -C library test-arm` on
the candidate. With the Unicorn environment and Palm toolchain on your
path, run the following from the repository root.

```sh
study=library/bench/baselines/2026-12-10-arm-export
python3 "$study/count-export.py" baseline-arm library/build/palm/arm \
  "$(command -v m68k-none-elf-nm)"
```

Use the [same TLS runner and four fixtures](../2026-12-10-arm-import/#reproduction)
with the two Full ARM PRCs. Keep the generated keys and session copies
in the private working directory.
