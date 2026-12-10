# Public P-256 field squaring on the m515

The new square reduced the median cold TLS 1.3 handshake by 155 ms and
the warm handshake by 35 ms against commit `d3f498e`. Together with that
commit's multiplication change, the savings against the published
v0.1.13 library are 465 ms cold and 120 ms warm.

| Median on stock-speed m515 | Published v0.1.13 | `d3f498e` | New square | Saved vs. `d3f498e` | Saved vs. v0.1.13 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold full handshake | 7,465 ms | 7,155 ms | 7,000 ms | 2.2% | 6.2% |
| Warm full handshake | 3,995 ms | 3,910 ms | 3,875 ms | 0.9% | 3.0% |
| Cold issuer signature | 2,040 ms | 1,890 ms | 1,820 ms | 3.7% | 10.8% |
| Cold CertificateVerify | 1,995 ms | 1,840 ms | 1,765 ms | 4.1% | 11.5% |
| Warm CertificateVerify | 1,015 ms | 940 ms | 895 ms | 4.8% | 11.8% |

## Handshake timing

Each build ran in two fresh copies of the same Palm OS 4.1 m515
CloudpilotEmu session at stock DragonBall speed. Each session alternated
five cold and five warm full TLS 1.3 handshakes against a local server.
The table pools ten observations per build and condition. The comparison
uses newly collected candidate timings and the two earlier runs of each
baseline, rechecked against the original Palm databases, library hashes
and server logs. The guest clock ticks every 10 ms.

Cold opens include library loading. A warm open reuses the trust context
and cached public point table, generates new X25519 keys and verifies
a new server signature. Timings exclude TCP connect and post-handshake
work. The cold samples ranged from 7.130–7.170 s on `d3f498e` and
6.980–7.040 s on the candidate. The warm ranges overlap at
3.870–3.930 s and 3.850–3.890 s respectively. All timed connections
negotiated X25519 and TLS_AES_128_GCM_SHA256 in one ClientHello.
Hostname and untrusted-CA rejection and the TLS 1.2 control passed.

[Raw Palm ticks](samples.csv) · [Medians and ranges](medians.csv) ·
[Three-build comparison](release-comparison.csv) ·
[Server checks](connections.csv) · [Inputs and hashes](provenance.json) ·
[Published baseline samples](../2026-12-09-dragonball-p256-products/samples.csv)

## Direct m515 square timing

Five chains of 4,096 in-place field squares took a median **1.660 s on
`d3f498e` and 1.430 s with the new square** (13.9% less time).
That is about 405 µs and 349 µs per square including loop overhead.
The five baseline batches took 165–166 ticks and the candidate batches
143–144 ticks on the same 100 Hz Palm clock.

The standalone app links each build's compiled production field objects
and exposes the local square symbol to the harness at link time. Both
builds ran the same five public starting values, one fresh offline m515
session per build. Only the chain is timed. For each sample the app
compares the entire final field element to an independent Python modular
exponentiation result before recording the time. All ten chains passed.
[Square timings](square-samples.csv) · [Binary and result hashes](square-provenance.json) ·
[Benchmark source](square-chain.c)

## What changed

Each public 256-bit Montgomery square already used three 128-bit squares.
Splitting each of those into three 64-bit squares lets the 68000 compute
a square with 90 word multiplies, down from 108. The 64-bit kernel
accumulates the six distinct cross products, doubles their sum once, and
adds the four diagonal squares. The signed differences and variable-time
word multiplies operate on public verification inputs.

On a linked TLS 1.3 verifier fixture, first use of a peer key fell from
4,496,826 to 4,249,546 instructions (5.5%). A cached key took 2,030,293
instructions, down from 2,128,945 (4.6%). Peak verifier stack was 2,984
bytes on first use and 1,328 bytes on a cache hit on both builds.
The full 68K library shrank from 642,681 to 642,481 bytes, with 100 bytes
saved in each of the TLS 1.2 and TLS 1.3 engines. The final source removes
the old square helper. All 18 PRC resource payloads rebuilt from this
source match the frozen candidate used for live timing.
[Linked profile](profile-summary.csv) · [Counts by function](profile-symbols.csv)

## Reproduction

Build the full 68K library separately from commit `d3f498e` and from the
candidate. Save each build's `palm` directory, including its PRC, ELF
files and object files. From the candidate checkout, build a standalone
app for each object set and run each in a fresh copy of the same m515
session. The following example assumes the two `palm` directories are
saved as `$PWD/base-palm` and `$PWD/candidate-palm`. Set `M515_SESSION`
and `CLOUDPILOT` to the saved session image and emulator executable.

```sh
fixture=library/bench/baselines/2026-12-09-dragonball-p256-squares/square-chain.py
out=library/build/bench/square-reproduction
for version in base candidate
do
    python3 "$fixture" build "$PWD/$version-palm" "$out/$version"
    python3 "$fixture" run --emulator "$CLOUDPILOT" --session "$M515_SESSION" \
        --dragonball-overclock 1 --prc "$out/$version/PalmTLSKeyExchangeBench.prc" \
        --output "$out/$version-run"
done
```

For the live handshakes, use the same eight-anchor server fixture, port
and benchmark app across builds, with `--group x25519`,
`--dragonball-overclock 1` and `--runs 2`.
[DragonBall handshake benchmark](../../README.md#dragonball-tls-13-handshakes)

Run `make check` and the linked field and verifier tests on both
`library.elf` and `library-tls13.elf` using the Unicorn Python
environment. The field oracle passed 8,060 cases on TLS 1.2 and 9,157 on
TLS 1.3. Each engine also passed 222 double-scalar vectors and the
projective comparison and cache checks. To reproduce the instruction
and stack profiles, pass both TLS 1.3 ELFs and the cross-toolchain's
`m68k-none-elf-nm` to the
[linked verifier profiler](../2026-12-09-dragonball-p256-verify/profile-p256.py).
