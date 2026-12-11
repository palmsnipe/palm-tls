# P-256 verification scalars on the m515

The 68K client saved **125 ms on a cold TLS 1.2 open** and **120 ms on
a cold TLS 1.3 open** compared with `c761be3`. Both protocols verify
two ECDSA signatures on the first connection to the test server. Repeats
verify a fresh handshake signature and can reuse the certificate check.

| Full open | Samples per build | Baseline median | Candidate median | Time saved |
| --- | ---: | ---: | ---: | ---: |
| TLS 1.2, P-256, cold | 6 | 6,850 ms | 6,725 ms | 1.8% |
| TLS 1.2, P-256, repeat | 6 | 4,175 ms | 4,125 ms | 1.2% |
| TLS 1.3, X25519, cold | 10 | 6,175 ms | 6,055 ms | 1.9% |
| TLS 1.3, X25519, repeat | 10 | 3,180 ms | 3,140 ms | 1.3% |

For TLS 1.3 the median signature phase fell from 3,415 to 3,300 ms
cold and 870 to 820 ms on repeat. The live `CertificateVerify` check
fell from 860 to 810 ms on repeat. Each phase has its own median. TLS
1.2 reports only the engine load and whole handshake.

CloudpilotEmu ran the same Palm OS 4.1 m515 image at 1× DragonBall speed
with a 100 Hz guest clock. We re-extracted two baseline sessions from the
[preceding comparison](../2026-12-10-dragonball-tls12-signatures).
The baseline Full PRC matched its archived SHA-256. Two fresh candidate
sessions used the same benchmark app, local OpenSSL server and eight
trust anchors. Each cold open follows a purge. The timer includes engine
load and handshake, excluding TCP setup and subsequent application data.

The candidate's slowest sample in each row was faster than the fastest
baseline sample. The gap between ranges for repeat opens was only one
guest clock tick. These measurements cover the emulator and local fixture.

[Individual samples](samples.csv) · [Medians and ranges](summary.csv) ·
[Phase comparisons](comparison.csv) · [Server logs](connections.csv) ·
[Build and input hashes](provenance.json)

## Arithmetic and memory

After wolfSSL checks the signature range and truncates the digest, the
named P-256 verifier needs two scalars, `e/s` and `r/s`, modulo the
group order `n`. The 68K code uses its existing 16-limb binary GCD with
a new initial coefficient `R mod n`, where `R = 2^256`. This yields
`R/s`. Multiplying by each numerator and applying Montgomery reduction
produces the two ordinary scalars without general division. This
variable-time inversion handles public data only. Private key operations
keep their existing inversion schedule.

The verifier reads the affine peer directly and uses its built-in
generator table. This avoids allocating two temporary points. After
the last scalar digit, the first scalar's storage is available for the
second possible X coordinate, `r+n`. Curve validation and the projective
comparison still run for each live signature.

| Linked TLS 1.3 verification on a repeated signer | Baseline | Candidate |
| --- | ---: | ---: |
| Instructions before the point verifier | 447,441 | 143,915 |
| Total verification instructions | 2,251,250 | 1,946,719 |
| Heap allocation requests | 16 | 6 |
| Peak live requested bytes | 12,240 | 5,320 |

The [linked profile](order-profile.csv) counts from entry to return of
`wc_ecc_verify_hash` on two distinct signatures under one key. The test
heap tracks outstanding requested bytes and excludes allocator overhead.
These figures describe the fixture. Other operand lengths can change
allocation counts. The Full and Modern 68K packages grew by 1,180 bytes,
and TLS 1.3 Only grew by 590 bytes. TLS 1.1 and the four ARM package
resources matched the baseline.

## Verification and reproduction

All 64 timed connections verified the chain and hostname, negotiated
AES-128-GCM without resumption and exchanged encrypted application data.
The standard runs rejected eight TLS 1.3 connections with the wrong
hostname or an untrusted CA. In a [separate run](controls.json), the
candidate rejected an altered certificate signature, a wrong hostname
and an untrusted CA immediately after successful TLS 1.2 repeat opens.
The [control runner](../2026-12-10-dragonball-tls12-signatures/README.md#reproduction)
also checked cache bypass and recovery.

Both linked engines passed 815 scalar pairs, nine invalid inputs, two
injected allocation failures, 222 double-scalar vectors and 120 end-to-end
ECDSA cases each. The signature oracle covers the rare second X coordinate
and cancellation to infinity. Field, key generation, agreement and private
trace checks also passed.

Build each revision with `make check`. Save the 68K Full PRC and the
contents of `library/build/palm/68k` for each. Follow the
[dual-protocol runner](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice, setting `REUSE_FIXTURE` to the first run's fixture for the second.
Pool guest observations by build, protocol and cold or repeat state.

With Unicorn installed, set `BASE` and `CANDIDATE` to the saved ELF
directories and `NM` to the cross-toolchain's `m68k-none-elf-nm`. The
[linked profile script](profile-order.py) uses the existing ECDSA oracle.
Run from the repository root.

```sh
d=library/bench/baselines/2026-12-11-dragonball-p256-order
python3 "$d/profile-order.py" "$BASE" "$CANDIDATE" "$NM"
for name in library.elf library-tls13.elf
do
    for test in p256_field p256_verify p256_fixed p256_variable
    do
        python3 "library/tests/${test}_68k_test.py" "$CANDIDATE/$name" "$NM"
    done
    python3 library/bench/baselines/2026-11-20-dragonball-ecdsa/p256-verify-oracle.py "$CANDIDATE/$name" "$NM"
done
```
