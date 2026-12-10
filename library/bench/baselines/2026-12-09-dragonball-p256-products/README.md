# Second Karatsuba split in 68K P-256 verification

Median full TLS 1.3 handshake time on the stock-speed m515 emulator fell
from 7.465 to 7.155 s cold (4.2%) and from 3.995 to 3.910 s warm
(2.1%) against the published v0.1.13 library.

| Median on the m515 | v0.1.13 | Candidate | Time saved |
| --- | ---: | ---: | ---: |
| Cold full handshake | 7,465 ms | 7,155 ms | 4.2% |
| Warm full handshake | 3,995 ms | 3,910 ms | 2.1% |
| Cold issuer signature | 2,040 ms | 1,890 ms | 7.4% |
| Cold CertificateVerify | 1,995 ms | 1,840 ms | 7.8% |
| Warm CertificateVerify | 1,015 ms | 940 ms | 7.4% |

## m515 benchmark

Both Full 68K libraries ran on CloudpilotEmu with Palm OS 4.1 at stock
DragonBall speed. Each version ran in two fresh copies of the same saved
session. Each session alternated five cold and five warm full handshakes.
Cold starts purged the engine and trust context. Warm starts reused the
trust context and public point table, negotiated fresh X25519 keys and
verified a fresh P-256 signature. Times include engine loading and exclude
TCP setup. Each table entry uses ten observations on a 100 Hz Palm clock.

Cold handshakes ranged from 7.420–7.480 s on v0.1.13 and 7.130–7.170 s
on the candidate. The warm ranges were 3.960–4.040 s and 3.870–3.930 s.
Median X25519 key generation and agreement were 540 ms and 1,760 ms on
both builds.

All 40 timed connections negotiated TLS_AES_128_GCM_SHA256 and X25519
with one ClientHello against the same eight-anchor fixture. Both versions
also passed hostname rejection, CA rejection and the TLS 1.2 control in
each session. The candidate is a local development build. A separate run
with the unchanged local build of v0.1.13 measured 7.440 s cold and
3.980 s warm, within 25 ms of the published baseline.

[Raw Palm ticks](samples.csv) · [Per-run medians and ranges](medians.csv) ·
[Server checks](connections.csv) · [PRC and fixture hashes](provenance.json) ·
[Local build control](control/medians.csv)

## Field multiplication

The public P-256 field multiplier splits a 256-bit product into three
128-bit products. Each of those now uses three 64-bit products. Each
64-bit product uses sixteen 68000 word multiplies. Together they use
144 word multiplies, down from 192. Register-based addition and
subtraction combine the three partial products before the existing
Montgomery reduction. This code operates on public coordinates.

On the same full-width signature fixture, peak verifier stack grew from
2,936 to 2,984 bytes on first use and from 1,280 to 1,328 bytes on a cache
hit. First verification used 422,748 word multiplies (down from 515,100).
The cached verification used 202,824 (down from 251,064). Total instruction
counts rose by 6.2% and 6.9%, respectively, because the extra additions
and carry handling take more instructions. The m515 timings above include
their cost.

The full candidate PRC is 642,681 bytes. It grew by 938 bytes against
the unchanged local build and by 974 bytes against the published library.
The local TLS 1.2 engine grew by 84 bytes and the TLS 1.3 engine by 854.

[Linked instruction and stack measurements](profile-summary.csv) ·
[Counts by function](profile-symbols.csv)

## Reproduction

Use the [DragonBall handshake benchmark](../../README.md#dragonball-tls-13-handshakes)
with `--dragonball-overclock 1 --group x25519 --runs 2`. The comparison
used port 23443, the same benchmark application and server fixture for
both libraries. To test the published binary, pass its
[PalmTLS68K.prc](https://github.com/palmsnipe/palm-tls/releases/download/v0.1.13/PalmTLS68K.prc)
to `run-emulator.py --library` with the matching handshake app and fixture.

Build the two versions with the same toolchain. For each candidate engine
(`library.elf` for TLS 1.2 and `library-tls13.elf` for TLS 1.3), run
`library/tests/p256_field_68k_test.py ELF NM` and
`library/tests/p256_verify_68k_test.py ELF NM` with the Unicorn Python
environment and the cross-toolchain's `m68k-none-elf-nm`. The field
oracle passed 7,730 cases on TLS 1.2 and 8,662 on TLS 1.3, including raw
products with opposite half-difference signs, equal halves and carries
into the top word. Both engines passed 222 double-scalar vectors and the
projective comparison and cache replacement checks. To reproduce the
[linked instruction profile](../2026-12-09-dragonball-p256-verify/profile-p256.py),
pass the baseline and candidate TLS 1.3 ELFs and the same nm executable.
