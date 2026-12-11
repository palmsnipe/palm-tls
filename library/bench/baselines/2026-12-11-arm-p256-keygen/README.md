# Single-call P-256 key generation on Palm OS ARM

PalmTLS now generates each P-256 key pair in one native call. The
connection RNG supplies a fresh 40-byte sample for each key pair.
The ARMlet reduces the sample modulo the group order
and returns the scalar and affine public key together. This removes
the 68K long division, temporary curve and point allocations, and a
round trip through PACE for affine mapping.

## TLS 1.3 opens

The timer starts after TCP connects and stops when the TLS handshake
completes. Cold opens include engine loading. Each mean covers 60 opens
per build, equally weighted across four certificate chains. The table
compares `8985c4e` with the candidate in milliseconds on cp-uarm at 100 MIPS.

| Open | Tungsten E2 (PXA255) | Time saved | Palm TX (PXA270) | Time saved |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 215.3 → 202.3 | 6.0% | 220.3 → 205.0 | 7.0% |
| Warm full | 101.7 → 90.3 | 11.1% | 102.8 → 90.5 | 12.0% |
| Resumed | 68.8 → 57.5 | 16.5% | 69.7 → 58.2 | 16.5% |

Each of the 24 combinations of board, chain and connection type had
a lower median by one or two 10 ms clock ticks. The means fell by
8.0–19.3 ms. Percentages use the unrounded means.

Both builds used the Full ARM library, eight trust anchors, P-256 ECDHE
and `TLS_AES_256_GCM_SHA384`. Each board and build ran three sessions
per chain, with five cold, five warm and five resumed opens per session.
The issuer and server keys were RSA-2048/P-256, RSA-4096/P-256,
RSA-2048/RSA-2048 and P-256/P-256. Server logs confirmed 360 ECDSA and
120 RSA-PSS full handshakes, 240 resumptions and one ClientHello per
open. The client checked the server identity during the handshake.
Application exchange and close were outside the timer.

The baseline was the [RSA squaring study](../2026-12-11-arm-rsa-square)
candidate. We verified its Full PRC and native image, extracted the
360 opens again from the 24 Palm backups and checked the server logs.
The candidate ran in a separate batch with the same fixture and session
images. We repeated the candidate batch after strengthening the startup
test vector. The comparison uses only that final build.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Chain comparisons](handshake-comparison.csv) · [Builds and provenance](handshake-metadata.json)

Other emulator jobs were running at 23 of 24 baseline launches and
none of the final candidate launches. We also checked both builds
back to back with the RSA-2048/P-256 chain and no other emulator
at launch. The E2 ran the baseline first and the TX ran it second.
With five observations per build and case on each board, the mean
cold, warm and resumed times fell by 14, 10 and 16 ms on the E2 and
14, 12 and 14 ms on the TX. These extra 60 opens are separate from
the main comparison.
[Paired samples](paired-opens.csv) · [Session hashes](paired-checks.json)

## Client key share

With profiling enabled, mean key-share time fell from **18.7 to
6.7 ms** on the E2 and from **18.7 to 7.0 ms** on the TX. The phase
ran once on every connection, including resumptions. These are averages
of 10 ms ticks from 20 full and ten resumed handshakes per board and
build. They used the RSA-2048/P-256 chain and `TLS_AES_128_GCM_SHA256`.
All four sessions passed TLS 1.2 full and resumed checks, trust and
hostname checks, purge, cancellation and cooperative slot isolation.
[Phase samples](keyshare-profile.csv) · [Checks and hashes](profile-checks.json)

## Linked key generator

The [linked probe](count-keygen.py) enters `wc_ecc_make_key_ex` in
each Palm ELF and dispatches into the corresponding ARM image under
Unicorn. It substitutes a deterministic RNG and models Palm traps and
heap allocations. The table uses a 40-byte sample counting down from
40 to 1. The counts were identical on the two XScale models.

| Engine | 68K instructions | Peak temporary heap | Deepest 68K stack write |
| --- | ---: | ---: | ---: |
| TLS 1.2 | 46,121 → 2,395 | 6,384 → 0 B | 364 → 226 B |
| TLS 1.3 and Browser | 59,643 → 3,697 | 12,528 → 0 B | 364 → 226 B |

Native instructions rose 2.2%, from 374,125 to 382,362. Native calls
fell from two to one and temporary allocations from four to zero.
The counts exclude RNG work, trap internals, heap implementation and
PACE translation. Heap sizes exclude the existing key and request.
[All vectors and fallback costs](instructions.csv)

When the probe forces the new call to fail after arithmetic and poisons
the output, wolfSSL recovers the same key with one draw in total.
This case takes three calls and reaches a 424-byte 68K stack depth.
The probe also exercises a disabled bridge, RNG failure, zero and
multiples of the order, leading-zero coordinates, request and key
guards, and erasure of the staged sample and results.

The [native trace check](trace-keygen.py) found identical basic-block
and data-address sequences for eight draws with nonzero residues on
each of TI925T, PXA255 and PXA270. The deepest native stack access was
872 bytes. The 68K integer import varies with the input size and the
trace check cannot measure operand-dependent hardware timing.
[Trace counts and hashes](traces.csv)

## Build size and controls

The native image grew 528 bytes to 52,380. Full ARM grew 2,104 bytes
to 706,327. Modern grew 1,984 bytes, TLS13 grew 1,256 and Browser
grew 1,276. The largest Browser code segment uses 64,983 of 65,000
bytes. The three 68K PRCs match their baselines apart from timestamps.

The [P-384 control](control-p384.py) checked both XScale models.
The TLS 1.3 and Browser engines matched an independent public-key
calculation and used only the generic multiplication command.
The TLS 1.2 engine rejected the unsupported curve without requesting
randomness. [Results for both builds](p384.csv)

On each emulator, Browser completed ten full and five resumed RSA
connections. The Full ARM library rejected a one-bit certificate
signature change after a valid warm connection, sent a fatal alert
before application data and accepted the restored certificate.
[Browser and invalid-signature checks](smoke-checks.json)

## Reproduction

Build `8985c4e` and the candidate with `make check` and
`make -C library profiles`. For each build save the Full ARM PRC,
`library/build/palm/armc0001.bin` and the three ELF files
`arm/library{,-tls13,-browser}.elf` together in a separate directory.
Set `before` and `after` to those directories. From the candidate tree,
with the Palm toolchain and Unicorn environment on the path, run

```sh
make -C library test-arm
study=library/bench/baselines/2026-12-11-arm-p256-keygen
for cpu in pxa255 pxa270; do
  python3 -B "$study/count-keygen.py" "$before" "$after" \
    "$(command -v m68k-none-elf-nm)" --cpu "$cpu"
  python3 -B "$study/control-p384.py" "$before" "$after" \
    "$(command -v m68k-none-elf-nm)" --cpu "$cpu"
done
python3 -B "$study/trace-keygen.py" "$after/armc0001.bin"
```

Use the [four-chain procedure](../2026-12-10-arm-import/README.md#reproduction)
with both Full PRCs. Change `('mixed4096', 1, '0403')` to
`('mixed4096', 3, '0403')` so that all four chains run three times per
board and build. For the [profiled test](../../README.md#full-and-resumed-tls-13-handshakes),
bind the handshake app to each native image with the mixed RSA-2048/P-256
fixture and select AES-128-GCM. Use the RSA-2048 server fixture for the
Browser check. Repeat the [one-bit signature test](../2026-12-11-arm-rsa-cert-cache/README.md#reproduction)
with the candidate Full PRC and fresh test state. Keep generated keys
and Palm backups private.
