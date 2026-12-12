# Signed P-256 generator multiplication on the m515

At stock speed on an emulated Palm m515, median P-256 public-key
generation fell from **730 to 580 ms** against `75d63a2`. This saved
150 ms (20.5%) per public key. The same table serves ECDSA verification,
so TLS 1.3 opens with X25519 also benefited.

| Operation | Samples per build | Baseline median | Candidate median | Time saved |
| --- | ---: | ---: | ---: | ---: |
| P-256 public key and encoding | 5 | 730 ms | 580 ms | 20.5% |
| P-256 shared secret | 5 | 1,970 ms | 1,970 ms | 0.0% |
| TLS 1.2, P-256, cold | 6 | 6,725 ms | 6,520 ms | 3.05% |
| TLS 1.2, P-256, repeat | 6 | 4,125 ms | 3,945 ms | 4.36% |
| TLS 1.3, X25519, cold | 10 | 6,055 ms | 6,000 ms | 0.91% |
| TLS 1.3, X25519, repeat | 10 | 3,140 ms | 3,085 ms | 1.75% |

These are guest times from CloudpilotEmu with Palm OS 4.1, a 1× DragonBall
and a 100 Hz Palm clock. Both offline runs used fresh session copies.
The [standalone app](../../key-exchange.c) loads five known scalars and
blinding values before timing multiplication and uncompressed point
encoding. All five baseline results were 730 ms. The candidate took
580–590 ms. Agreement spanned 1,970–1,980 ms in both builds. Differences
of a single tick in the X25519 controls are within the clock resolution.

[Key exchange samples](key-exchange.csv) · [App and object hashes](key-exchange-provenance.json)

## Full opens

We re-extracted the two baseline sessions from the
[previous study](../2026-12-11-dragonball-p256-order) and checked them
against the original server logs and archived samples. The measured Full
68K library from `1e0c1ff` matches the `75d63a2` build byte for byte
apart from the two database timestamps. Both candidate sessions were
fresh and used the same benchmark app, m515 image, local server fixture
and eight trust anchors.

Each session ran five TLS 1.3 cold and repeat pairs, two rejection tests
and three TLS 1.2 pairs. Cold opens follow a purge. Repeat opens keep the
engine loaded and TLS 1.3 also retains its trust context. Each timed open
includes engine load and the handshake. TCP setup and encrypted application
I/O fall outside the timer. All 64 timed connections verified the hostname
and certificate chain, negotiated AES-128-GCM with fresh ephemeral keys
and exchanged encrypted data. All eight wrong-hostname or untrusted-issuer
checks failed as expected.

The TLS 1.3 median signature phase fell from 3,300 to 3,230 ms cold and
820 to 780 ms on repeat. X25519 key generation and agreement stayed at
450 and 1,460 ms. Phase medians need not sum to the overall median.
The cold TLS 1.3 ranges touch at 6,030 ms. TLS 1.2 reports only engine
load and whole handshake times. These samples describe the emulator
and local fixture. Physical hardware and remote servers can differ.

[Individual opens](samples.csv) · [Medians and ranges](summary.csv) ·
[Phase comparisons](comparison.csv) · [Connection outcomes](connections.csv) ·
[Build and fixture hashes](provenance.json)

## Arithmetic and footprint

The [generator](../../../tools/generate-p256-comb.mjs) stores 64 affine
points for seven teeth spaced 37 bits apart. Negating Y supplies the
opposite signs. The [68K implementation](../../../src/tls_p256_68k.c)
uses the odd scalar `K = k` for odd inputs and `K = n - k` for even
inputs, with a masked final Y negation for the latter. The leading term
is positive at bit 258. Each lower sign at bit `i` is positive exactly
when bit `i + 1` of K is set. The signed sum is
`1 + 2 * floor(K / 2) = K`.

Every digit is nonzero. The first point takes the random projective
scale once. The remaining 36 windows each double and add in place.
The old schedule ran 43 doublings and 43 candidate additions and
calculated a blinded starting point every time. Private lookups scan
all 64 rows, reducing total visits from 2,709 to 2,368. Public ECDSA
verification indexes the same table directly using public scalars and
handles zero and exceptional points separately.

| Linked TLS 1.2 routine | Instructions before | Instructions after | Stack before | Stack after |
| --- | ---: | ---: | ---: | ---: |
| Public-key generation | 2,201,185 | 1,761,046 | 1,132 B | 1,020 B |
| Agreement | 5,907,340 | 5,907,202 | 3,004 B | 2,922 B |
| ECDSA, new signer | 4,086,540 | 4,010,283 | 3,186 B | 3,186 B |
| ECDSA, cached signer | 1,947,048 | 1,871,506 | 1,552 B | 1,596 B |

These are linked 68000 instruction counts and entry-relative stack
depths on deterministic fixtures. Key generation used 20.0% fewer
instructions. In both TLS engines the ECDSA fixture used 1.9% fewer
instructions cold and 3.9% fewer on a second signature. Cached
verification needed 44 extra stack bytes. The higher cold peak stayed
unchanged, as did six heap requests and 5,320 peak live requested bytes.

The table grew by 64 bytes per engine. The Full 68K PRC grew from
649,123 to 649,935 bytes. Modern also grew by 812 bytes and TLS 1.3
Only by 406 bytes. The TLS 1.1 ELF, generated ARM table, ARM image and
all four ARM packages' resources matched the baseline.

[Key exchange profile](stack.csv) · [ECDSA profile](verify.csv) ·
[Package checks and hashes](package-checks.json)

## Verification and reproduction

Both linked engines passed 552 fixed-base cases each. The
[fixed-base test](../../../tests/p256_fixed_68k_test.py) reconstructs all
64 points independently, tests both signs and scalar parities and checks
the blinded intermediate points before all 36 doublings on four inputs.
The four instruction and data-address traces matched within each engine
(1,761,046 instructions and 798,609 accesses). These are regression checks
on the tested inputs. They do not establish hardware timing behavior.

Each engine also passed 66 agreement cases and six rejections, 815
verification scalar pairs, nine rejected inputs, two injected allocation
failures, 230 double-scalar vectors and 120 end-to-end ECDSA cases.
Field and point checks, verification cache tests and private agreement
trace comparisons passed. The ARM oracles passed on TI925T, PXA255 and
PXA270.

Run `make check` for each revision. Save the Full 68K PRC and the
contents of `library/build/palm/68k` separately. Follow the
[key exchange instructions](../../README.md#dragonball-x25519-and-p-256-key-exchange)
at 1× for each revision. Use the
[dual-protocol runner](../2026-12-09-dragonball-private-p256/README.md#reproduction)
twice with the saved PRCs, setting `REUSE_FIXTURE` to the first run's
fixture directory on the second run. Pool individual opens by build,
protocol and cold or repeat state before computing medians.

With Unicorn installed, set `BASE` and `CANDIDATE` to the saved ELF
directories and `NM` to the toolchain's `m68k-none-elf-nm`. Run from
the repository root with the candidate tests.

```sh
d=library/bench/baselines
for name in library.elf library-tls13.elf
do
    for test in p256_field p256_verify p256_fixed p256_variable
    do
        python3 "library/tests/${test}_68k_test.py" "$CANDIDATE/$name" "$NM"
    done
    python3 "$d/2026-11-20-dragonball-ecdsa/p256-verify-oracle.py" "$CANDIDATE/$name" "$NM"
done
profile="$d/2026-12-09-dragonball-private-p256/profile-stack.py"
python3 "$profile" "$BASE/library.elf" "$NM" --build baseline
python3 "$profile" "$CANDIDATE/library.elf" "$NM" --build candidate
python3 "$d/2026-12-11-dragonball-p256-order/profile-order.py" "$BASE" "$CANDIDATE" "$NM"
```

The last column of `verify.csv` adds stack depth to the
[verification profile](../2026-12-11-dragonball-p256-order/profile-order.py).
For each `wc_ecc_verify_hash` call, initialize the minimum stack pointer
to `self.STACK` and take the minimum of A7 at every instruction in
`count`. Subtract that minimum from `self.STACK`, as in the
[stack profile](../2026-12-09-dragonball-private-p256/profile-stack.py).
The first eight columns matched the unmodified profile.
