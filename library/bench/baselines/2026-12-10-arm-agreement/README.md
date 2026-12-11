# Single-call P-256 key agreement on Palm OS ARM

Compared with `c7372a1`, PalmTLS now requests a mapped P-256 product and
copies its 32-byte X coordinate directly to wolfSSL. This keeps the
intermediate point on ARM and removes two heap allocations. The native
ARM code and the public PalmTLS ABI are unchanged.

## TLS 1.3 session opens

Mean milliseconds from TCP connection through handshake completion in
CloudpilotEmu at 100 MIPS. Each cell compares 50 baseline opens with
50 candidate opens. These results cover emulation only.

| Open | Tungsten E2 (PXA255) | Time saved | Palm TX (PXA270) | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 221.2 → 213.8 | 3.3% | 223.0 → 218.4 | 2.1% |
| Warm full | 122.8 → 118.0 | 3.9% | 124.2 → 118.2 | 4.8% |
| Resumed | 75.2 → 69.6 | 7.4% | 74.2 → 69.8 | 5.9% |

The guest clock advances in 10 ms ticks. The means fell by 2.0–9.3 ms
across the 24 combinations of board, certificate chain and session type.
Individual samples overlap. Thirteen medians stayed unchanged and eleven
fell by one tick. [Breakdown by chain](handshake-comparison.csv)

The Full ARM client used P-256 ECDHE, including on resumption,
`TLS_AES_256_GCM_SHA384` and eight trust anchors. Each 50-open group
includes 15 connections apiece with RSA-2048/P-256, RSA-2048/RSA-2048
and P-256/P-256 issuer and server keys, plus five with RSA-4096/P-256.
Each emulator session ran five cold, warm and resumed sets. The cold open
includes engine loading. Application exchange and close are outside the
timer. Profiling was off.

All 600 opens passed trust, hostname and application checks. The server
confirmed 280 ECDSA and 120 RSA-PSS handshake signatures, 200 resumptions
and one ClientHello per open. Baseline and candidate runs were separate
batches. The 300 baseline samples were re-extracted from the
[export study](../2026-12-10-arm-export) and checked against its database
and server log hashes. The candidate used the same fixtures and sessions.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Builds and provenance](handshake-metadata.json)

## Where the time went

A separate profiled run used the mixed RSA-2048/P-256 chain and
`TLS_AES_128_GCM_SHA256`. Each board and build ran 20 full and ten
resumed handshakes. The key-agreement phase includes peer import,
validation, multiplication, mapping and result handling.

| Mean key-agreement time | Baseline | Candidate | Time saved |
| --- | ---: | ---: | ---: |
| Tungsten E2 | 21.33 ms | 14.67 ms | 31.3% |
| Palm TX | 21.67 ms | 14.67 ms | 32.3% |

Every open reported one import, one validation and one multiplication.
Separate map calls fell from 30 to zero per board. The multiply time now
includes affine conversion. All [profile checks](profile-checks.json)
passed, including full and resumed TLS 1.2 connections on both boards.
In [additional checks](smoke-checks.json), Browser completed 30 TLS 1.3
opens. Both Full ARM clients rejected a corrupted certificate signature
before sending application data.

## Linked code and memory

The [probe](count-agreement.py) runs the linked 68K
`wc_ecc_shared_secret_ex` and dispatches native traps to the real ARM
image in Unicorn's PXA255 model. The table shows the full-width vector.
Instruction counts cover the guest 68K code executed under PACE. They
exclude native arithmetic, OS trap internals, allocator internals and
PACE translation. The heap figures are the total requested by the two
simultaneously live allocations for the curve and working point.

| Engine | Native calls | 68K instructions | Temporary heap | Deepest 68K stack write |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.2 | 2 → 1 | 23,034 → 1,393 | 3,194 → 0 B | 286 → 168 B |
| TLS 1.3 and Browser | 2 → 1 | 30,717 → 1,400 | 6,266 → 0 B | 286 → 168 B |

The probe also checks a leading zero and a finite point with X equal
to zero, odd output alignment, guard bytes, short and oversized output
buffers, missing RNG, a copied curve descriptor and forced native failure.
The fallback retains the previous two-call path. The direct path clears
the staged scalar and both result coordinates after dispatch.
[All vectors](instructions.csv)

The Full ARM PRC grew from 703,051 to 703,991 bytes. Modern grew by
940 bytes, TLS13 by 472 and Browser by 448. The native image stayed
at 51,676 bytes with the same SHA-256 digest. All resources of the
three standalone 68K libraries were identical.

## Reproduction

Run `make check` at `c7372a1`. Save the Full ARM library as `baseline.prc`
and the ELF files from `library/build/palm/arm` in `baseline-arm/`.
Run `make check` and `make -C library test-arm` on the candidate. From
the project root with the Unicorn environment and Palm toolchain on
your path, run

```sh
study=library/bench/baselines/2026-12-10-arm-agreement
python3 "$study/count-agreement.py" baseline-arm library/build/palm/arm \
  library/build/palm/armc0001.bin "$(command -v m68k-none-elf-nm)"
```

Use the [four-chain TLS procedure](../2026-12-10-arm-import/#reproduction)
with the two Full ARM libraries. For the [profile comparison](../../README.md#full-and-resumed-tls-13-handshakes),
build `PalmTLSHandshakeBench.prc` against the mixed fixture's
`handshake_vectors.inc` and run each build once per board with the same
fixture, P-256 and AES-128-GCM. Keep generated keys, session copies and
device backups in the private working directory.
