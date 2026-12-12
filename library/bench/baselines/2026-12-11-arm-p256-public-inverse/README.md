# Public P-256 inversion on ARM

Against `2ded77b`, the ARMlet roughly halved the time to prepare
the two ECDSA verification scalars. That operation uses one inversion
modulo the group order. The same routine now normalizes the table of
odd multiples of a public peer point for key agreement.

## Paired Palm measurements

| Operation | Model | Before ms | After ms | Time saved | Faster pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| Prepare ECDSA scalars | Tungsten E2 / PXA255 | 0.5518 | 0.2783 | 49.56% | 10/10 |
| Prepare ECDSA scalars | Palm TX / PXA270 | 0.6982 | 0.3467 | 50.35% | 10/10 |
| Multiply peer point and map | Tungsten E2 / PXA255 | 11.641 | 11.016 | 5.37% | 9/10 |
| Multiply peer point and map | Palm TX / PXA270 | 14.375 | 13.906 | 3.26% | 9/10 |

These medians include a Palm OS native call per operation. Command 6
takes the digest and public signature and returns `w = s⁻¹`, `ew` and
`rw` modulo the order. The [instruction probe](instructions.csv)
counts the subsequent signature point calculation `ewG + rwQ` separately. Command 1
includes the public peer table, private multiplication and final
conversion to affine coordinates.

The [paired driver](paired.py) loads both native images into the same
Palm app, warms both and alternates which image runs first. It swaps
the two resource slots for a second launch. Each board ran ten pairs
per operation at 100 MIPS in cp-uarm. Batches of 1,024 scalar preparations
and 64 peer multiplications amortize the 10 ms guest clock tick. All
43,520 timed calls checked the status. Each batch ended with a complete
buffer comparison against independent Python arithmetic. The same
representative inputs were used for both builds. No other cp-uarm
process was detected at the four launches.
[Raw ticks](paired-samples.csv) · [Summary](paired-summary.csv) · [Checks](paired-checks.json)

## Algorithm and scope

The [ARMv4T routine](../../../arm/multiply.c) runs a binary extended
GCD on the pairs `(a, scale)` and `(m, 0)`. For each pair `(u, x)`,
`u × scale ≡ a × x (mod m)`. The routine first removes powers of two
from the input. Once both operands are odd, it subtracts them, swaps
the pairs on borrow and strips all trailing zero bits from the absolute
difference. The eight words stay in registers while shifting. The
coefficient is updated by the same subtraction and number of modular
halvings. Each odd coefficient gets an extra modulus before halving,
including the carry above bit 255.

Both moduli are prime. The nonzero input is less than the modulus,
so the operands remain coprime. Each update strictly decreases the
larger operand, and only the updated operand can newly reach one.
Its coefficient is then `scale / a` modulo `m`.

The routine is variable-time. It has two public inputs in PalmTLS.

- The ECDSA order calculation checks that `0 < s < n` and starts with
  scale one. The portable path retains its original binary inverse.
- The window table depends on the public peer point. The code rejects
  a zero doubling Z or a zero X difference before accumulating the
  product of nonzero factors. For the resulting `a = zR`, a scale of
  `R² mod p` gives `R/z` in the Montgomery domain. This replaces an
  exponentiation during table construction, before the scalar is read.

The final affine map of a private product still uses the fixed addition
chain. Its 255 squares and 12 multiplications are independent of the
input. Private table scans and the generator comb are unchanged.

## Instruction counts and memory

The numbers below come from Unicorn on both XScale models, using
[the paired inputs](instructions.csv) and four request alignments.
The stack columns report the [deepest access](stack.csv) in bytes
for aligned requests. Counts for public operands vary with the input.

| Operation | Before instructions | After instructions | Stack before | Stack after |
| --- | ---: | ---: | ---: | ---: |
| ECDSA scalar preparation | 46,120 | 23,473 | 448 | 452 |
| Peer multiplication, raw | 981,965 | 940,644 | 2,264 | 2,264 |
| Peer multiplication, affine | 1,044,856 | 1,003,526 | 2,264 | 2,264 |
| ECDSA point check, valid | 991,291 | 991,286 | 4,600 | 4,592 |
| Generator multiplication, affine | 298,828 | 298,819 | 768 | 768 |

Combining the two native commands for this valid signature gives
1,037,411 → 1,014,759 instructions, a **2.18%** reduction. This estimate
excludes both 68K bridge calls. The point check still dominates the
work even after speeding up scalar preparation.

The [varied-input test](count-public.py) checked all outputs and
recorded calls to the new inverse. Across 128 random scalar preparation
requests the median count fell from 45,534.5 to 23,400. For 24 peers
and three scalars per peer it fell from 1,044,856 to 1,003,134.5.
Each peer gave exactly one inverse call on the same table Z for all
three scalars. Key generation and standalone mapping made none.
[Per-request data](public.csv)

The ARM image shrank from 55,660 to 55,300 bytes. Only `armc:1` changed
among the resources of the four ARM packages. The four engine ELFs,
both generated comb tables and all resources of the three 68K packages
matched the baseline. [Package checks](package-checks.json)

## TLS 1.3 opens

The Full ARM package averaged **87.58 → 86.42 ms** across both boards,
four certificate chains and all three open types. Each cell below
compares 60 opens per build.

| Phase | E2 mean ms | TX mean ms | E2 median ms | TX median ms |
| --- | ---: | ---: | ---: | ---: |
| Cold full | 147.83 → 146.33 | 152.17 → 151.67 | 150 → 140 | 150 → 150 |
| Warm full | 69.17 → 68.67 | 68.50 → 66.83 | 70 → 70 | 70 → 70 |
| Resumed | 43.50 → 41.33 | 44.33 → 43.67 | 40 → 40 | 40 → 40 |

The [release client](../../release.c) times from TCP connection
completion through TLS readiness. Cold opens include engine loading
and trust setup. Each board ran three sessions per chain, with five
cold, warm and resumed triples per session. All used eight trust
anchors, P-256 ECDHE and `TLS_AES_256_GCM_SHA384`.

The [baseline](../2026-12-11-arm-p256-comb) contributed 360 opens
rechecked against the original guest databases and server logs.
The candidate added 360 new opens. The four issuer and server pairs
were RSA-2048 with P-256, RSA-4096 with P-256, two RSA-2048 keys and
two P-256 keys. The server confirmed 360 ECDSA full handshakes,
120 RSA-PSS full handshakes and 240 resumptions, each with a single
ClientHello.

Interpret the small differences cautiously. The builds ran in separate
batches. Other cp-uarm processes overlapped two baseline sessions and
none of the candidate sessions. The guest timer advances in 10 ms
increments. Of 24 board, chain and open type comparisons, the mean
improved in 14, held in seven and increased by 0.67 ms in three.
[Samples](handshake-samples.csv) · [Summary](handshake-summary.csv) ·
[Comparison](handshake-comparison.csv) · [Metadata](handshake-metadata.json)

The [Browser smoke test](smoke-checks.json) passed ten full RSA-PSS
opens and five resumptions per board. An additional [AES-128-GCM
profile](mixed-profile.csv) covered 120 opens across both builds.
Both boards passed the [six regression checks](mixed-checks.json)
for trust ownership, hostname and CA handling, purge, cancellation,
slot isolation, and full and resumed TLS 1.2.

## Tests and reproduction

The [direct test](check-inverse.py) measured the linked routine on
TI925T, PXA255 and PXA270. It checked both moduli, long shifts across
word boundaries, near-modulus inputs, random samples, saved registers,
stack restoration and buffer guards. All [1,938 calls](inverse.csv)
matched Python inverses. The [signed-window probe](windows.csv)
covered each of 1,632 digit and window combinations per CPU.

The [crypto oracles](../../../tests/crypto_oracle_test.py) covered 474
order preparations, 148 scalar products, 183 double-scalar operations
and 67 key generation cases per backend. They also checked invalid
points and signatures, unchanged output on errors and identical control
and address traces across valid private scalars for each fixed peer.
These traces do not establish timing properties on physical processors.
[Prior key generation traces](baseline-keygen-traces.csv) ·
[New traces](keygen-traces.csv)

Build `2ded77b` with `make check` and `make -C library profiles`.
Save `library/build/palm/PalmTLSArm.prc` and
`library/build/palm/armc0001.bin` as `baseline.prc` and `baseline.bin`.
Repeat for the candidate and run `make -C library test-arm`. From the
candidate repository root, activate the project's Unicorn environment
and use the ARM toolchain's `arm-none-eabi-objcopy` on PATH.

```sh
base=library/bench/baselines
study="$base/2026-12-11-arm-p256-public-inverse"
image=library/build/palm/armc0001.bin
obj=library/build/palm/armlet.o
probe="$base/2026-12-08-arm-p256/count-p256.py"
python3 -B "$probe" baseline.bin "$image"
python3 -B "$probe" baseline.bin "$image" --stack
python3 -B "$study/check-inverse.py" "$image" "$obj"
python3 -B "$study/count-public.py" baseline.bin "$image" "$obj"
python3 -B "$base/2026-12-11-arm-p256-window/check-windows.py" "$image" "$obj"
for file in baseline.bin "$image"; do
  python3 -B "$base/2026-12-11-arm-p256-keygen/trace-keygen.py" "$file"
done
```

For the paired timing test, export `CP_UARM`, `E2_SESSION` and
`TX_SESSION` with the executable and initialized session paths. Store
guest backups and generated keys privately.

```sh
work=$(mktemp -d)
python3 -B "$study/paired.py" "$work/paired" baseline.prc \
  library/build/palm/PalmTLSArm.prc
```

For the [four TLS fixtures](../2026-12-10-arm-import/README.md#reproduction),
change `('mixed4096', 1, '0403')` to `('mixed4096', 3, '0403')` in the
generated runner before launching it. For the Browser test, use the RSA
server fixture and [bind the client](../../bind-release-image.py) to
`PalmTLSArm-Browser.prc`. Use the [handshake profiler](../../README.md#full-and-resumed-tls-13-handshakes)
for the AES-128 regression runs.
