# Cold P-256 table preparation on the Palm m515

At stock speed the optimized build took 8.49 s for a cold full handshake and 4.75 s for a warm full handshake. Cold time fell by 0.56 s (6.2%) versus the split-scalar CertificateVerify commit. The earlier build, before the cold regression, measured 8.61 s cold and 5.84 s warm in the same run series.

| m515 speed | Full handshake | Before regression `80d8a0a` | Split-scalar `ea6a0c6` | Optimized |
| --- | --- | ---: | ---: | ---: |
| Stock | Cold | 8.61 s | 9.05 s | 8.49 s |
| Stock | Warm | 5.84 s | 4.85 s | 4.75 s |
| 16× | Cold | 540 ms | 560 ms | 530 ms |
| 16× | Warm | 360 ms | 300 ms | 300 ms |

Each cell is the median of five full TLS 1.3 connections. Cold includes engine loading and trust setup. Warm immediately follows cold with the same context and server key. TCP setup is outside the timer. The clock resolution is 10 ms at both emulator speeds. Individual samples, total ranges, and separate issuer and live verification times are available in the [summary](summary.csv).

## Where the time went

At stock speed the two cold peer-table operations together fell from 2.35 s to 2.02 s. The table-only intermediate build measured 2.26 s in that phase and 8.96 s for the full handshake. Each warm connection still verified a fresh CertificateVerify signature. Its median fell from 1.31 s to 1.21 s. Median warm table lookup was below one timer tick.

* Each 64-doubling chain now produces the base and its triple in projective coordinates using their common Z after the first doubling. The three shifted bases and four triples share one batch inversion. Previously the verifier normalized the bases and triples separately. [Equal-Z addition formulas](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html)
* Eight-word multiplication and squaring accounted for 52.7% of the baseline table-preparation instructions on one fixed public key. The public kernels now emit products in native big-endian order, combine them using 32-bit carry chains, and keep frequently used limbs in data registers. Modular correction uses the four signed powers of two that remain in the P-256 prime modulo 2²⁵⁶. [Field instruction counts](field-instructions.csv)
* The verifier writes coordinates into their final table slots and reads a cache hit directly. Publishing a new 512-byte table still requires a valid signature for the exact peer key.

On the same full-width scalar fixture, preparing one peer table took 2,965,990 instructions before and 2,363,638 after. A lookup after a different valid signature for that key fell from 740 to 548 instructions. The figures cover the peer-table phase of the linked 68000 verifier. [Baseline table trace](baseline-table-instructions.csv) · [Optimized table trace](optimized-table-instructions.csv) · [Baseline lookup trace](baseline-lookup-instructions.csv) · [Optimized lookup trace](optimized-lookup-instructions.csv)

The full 68K PRC grew by 1,152 bytes, from 640,361 to 641,513. Both linked TLS 1.3 engines have a 59,248-byte writable segment. The new code allocates no heap memory. For the linked verifier input above, the deepest stack write was 1,966 bytes below the entry stack pointer on the baseline and 1,948 bytes on the optimized build, on both a first and a repeated key. This measurement covers the verifier call on that fixture.

## Setup and verification

All builds used the same CloudpilotEmu executable, Palm OS 4.1 m515 saved session, benchmark PRC, local eight-root trust fixture, and P-256 server key. Each build ran five cold/warm pairs at stock speed and five at 16×. The pre-regression run used the archived PRC, and the freshly built baseline TLS 1.3 ELF matched the one from the split-scalar benchmark byte for byte. The server recorded X25519, AES-128-GCM, one ClientHello and a full handshake on every timed connection. All runs also passed the hostname, bad-CA, and TLS 1.2 regression checks. [Build and fixture hashes](metadata.json) · [Handshake benchmark and reproduction commands](../../README.md#dragonball-tls-13-handshakes)

The optimized ELF passed 5,866 field cases, 150 verification vectors plus cache replacement and invalid-signature cases, and byte-for-byte checks of all eight table entries for independently generated keys. The linked fixed-base and variable-base P-256 tests passed, including their private-scalar instruction and data-address trace comparisons. `make check` passed, including the Palm profile builds. To reproduce the table instruction traces, use the [linked verifier profiler](../2026-11-21-dragonball-live-certverify/profile-verify.py) with `--peer-table` on each ELF, adding `--warm` for a lookup.
