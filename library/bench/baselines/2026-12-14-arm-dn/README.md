# ARM X.509 distinguished-name parsing

## Full TLS 1.3 connections

The largest time savings over `ece9f4c` came with three attributes per
name on the Tungsten E2 and 32 trust anchors on the Palm TX.
With the standard eight-anchor workload, the mean cold open improved
slightly on the PXA255 and regressed slightly on the PXA270. The
cold median remained 130 ms on both boards. Warm full and resumed
opens were slower in this comparison.

### Eight anchors with common-name-only certificates

Mean milliseconds from the baseline to the candidate. Combined rows
include 40 opens per build and board, 20 for each issuer.

| Workload | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 128.00 → 126.25 (−1.37%) | 132.50 → 134.00 (+1.13%) |
| Warm full | 64.50 → 66.50 (+3.10%) | 61.25 → 64.75 (+5.71%) |
| Resumed control | 41.50 → 43.75 | 41.00 → 43.50 |
| Cold full, P-256 issuer | 124.50 → 122.50 | 130.50 → 130.50 |
| Cold full, RSA-2048 issuer | 131.50 → 130.00 | 134.50 → 137.50 |

On E2, six of eight launch pairs improved for cold opens, one tied and
one regressed. On TX, three improved, two tied and three regressed.
The TX cold samples averaged 107.5 ms inside the reported handshake
phase in both builds. Their mean engine load increased from 24 to
25 ms. The open timer also includes work outside those two phases.

Eleven of 32 launches detected another cp-uarm process at startup.
Dropping both launches from every affected pair left five pairs per
board. In that subset, cold means changed from 128.8 to 126.4 ms on
E2 and 132 to 134 ms on TX. The launch check samples host activity
at one instant. Resumption skips the new code and still moved by
2.25–2.50 ms across the complete sample, so small differences cannot
be attributed confidently to name parsing.

[480 opens](samples.csv) · [Means, medians and p90](comparison.csv) · [Pairs with no other emulator detected](quiet-pairs.csv)

### Eight P-256 anchors with country, organization and common name

Each name had three single-valued relative distinguished names (RDNs).
Each mean below covers 20 opens per build and board.

| Workload | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 130.50 → 123.00 (−5.75%) | 134.50 → 129.50 (−3.72%) |
| Warm full | 64.00 → 63.00 (−1.56%) | 65.50 → 62.50 (−4.58%) |
| Resumed control | 41.00 → 40.00 | 43.50 → 42.50 |

Cold means fell in all eight pairs. Cold medians fell from 130 to
120 ms on the E2 and held at 130 ms on the TX. Three of 16 launches
detected another emulator. The remaining three complete pairs per
board showed cold reductions of 5.61% on E2 and 3.48% on TX.
The warm differences were smaller and the resumed means moved by
1 ms on both boards.

[240 opens](multi-samples.csv) · [Three-RDN comparison](multi-comparison.csv) · [Pairs with no other emulator detected](multi-quiet-pairs.csv)

## What changed

The comparison starts at `ece9f4c`, which already decodes the outer
certificate and extensions on ARM. [Command 27](../../../ARM.md) now
scans a complete issuer or subject distinguished name in the same ARM
call that computes its SHA-256 digest. This removes a 68K ASN.1
template walk for each RDN. wolfSSL
still interprets each attribute and decides how to handle its value.
The native scan finishes before any attribute is stored. Unsupported
inputs and failed requests keep the original parser and hash path.

The [package comparison](images.csv) records the exact builds. The
ARM image grew from 57,276 to 58,268 bytes. The ARM Full, Modern and
TLS13 packages each grew by 1,344 bytes, with the largest engine
bank unchanged at 64,569 bytes. Browser only gained the 992 image
bytes and does not issue command 27. The three standalone 68K
packages have identical resources across builds.

## Timing method

The [paired runner](../2026-12-14-arm-trust/paired.py) alternated the
launch order of the two Full ARM packages. Each board and issuer had
four pairs of launches. Each launch made five cold full, five warm
full and five resumed connections using the same local fixture for
both builds. The [Palm client](../../release.c) measures the TLS open
after TCP connects. It checks an encrypted request and reply separately.
The runner checks the package and ARM image hashes, session image,
device, guest results and server logs, including the negotiated cipher,
group, signature scheme, ClientHello count and ticket reuse.

The eight-anchor fixtures used P-256 key exchange and a P-256 leaf with
`TLS_AES_256_GCM_SHA384`. The standard fixtures use only a common name.
One has a P-256 issuer, the other an RSA-2048 issuer with seven other
P-256 anchors. A separate P-256 fixture adds country and organization
as independent RDNs to every name. Compare builds within each fixture.
The extra attributes also change certificate and trust bundle sizes.

Cold opens purge cached state and include loading the engine and
importing trust. Warm opens run a full handshake on an existing
context. Resumed opens skip certificate parsing and provide a control.
The cp-uarm emulator ran with a 100 MIPS ceiling on both boards.
The clock advances in 10 ms ticks. Fractions of a tick are averages
and host scheduling affects the results. Physical device times remain
unmeasured.

## Profiled cold opens with 32 roots

The [trust probe](../2026-12-11-arm-pem/trust.py) used a separate
18,308-byte P-256 trust bundle and `TLS_AES_128_GCM_SHA256`. It
measured engine load separately. Each mean below covers 20 cold
opens per build and board. The phases overlap because trust setup
includes decoding and the handshake includes trust setup.

| Phase, mean ms | Tungsten E2 (PXA255) | Palm TX (PXA270) |
| --- | ---: | ---: |
| Certificate decoding | 78.5 → 64.0 | 69.5 → 63.5 |
| Trust setup | 106.0 → 101.5 | 110.0 → 101.0 |
| Full handshake | 181.0 → 177.0 | 183.0 → 173.5 |
| Engine load | 20.0 → 20.0 | 21.5 → 22.0 |
| **Load plus handshake** | **201.0 → 197.0 (−1.99%)** | **204.5 → 195.5 (−4.40%)** |

Median load plus handshake held at 200 ms on E2 and fell from
200 to 190 ms on TX. All 80 cold opens converted, decoded and stored
exactly 32 anchors. The probe also timed 160 opens reusing a context
or parsed trust. Eight emulator launches passed the checks for owned
trust, bad CA and hostname, purge, cancellation, cooperative slot
isolation and TLS 1.2 full and resumed connections. No other emulator
was detected at the start of those launches.

[Trust samples](trust-profile.csv) · [Run checks and digests](trust-checks.json)

## Linked certificate decoding

[The Unicorn probe](count-decode.py) runs the linked 68K `ParseCert`
against the matching ARM image. Counts were the same on both CPU
models. Guest figures include the 68K bridge and exclude PACE
translation and Palm trap internals. Native counts include dispatch.
The two columns count different instruction sets and should be read
separately. The probe decodes the certificates in isolation. The
full connections above exercise peer authentication.

| Input | 68K instructions | ARM instructions |
| --- | ---: | ---: |
| Eight P-256 roots | 74,464 → 66,024 | 62,512 → 67,608 |
| RSA-2048 and seven P-256 roots | 75,888 → 67,448 | 62,572 → 67,668 |
| 32 P-256 roots | 297,658 → 263,700 | 250,048 → 270,630 |
| RSA-4096 and seven P-256 roots | 75,968 → 67,528 | 62,572 → 67,668 |
| One P-384 root | 9,989 → 8,646 | 9,665 → 10,453 |
| Eight P-256 roots with three RDNs | 91,488 → 70,448 | 77,320 → 85,952 |
| P-256-issued leaf with three RDNs per name | 16,361 → 11,236 | 14,251 → 16,395 |
| P-256-issued leaf | 12,645 → 10,670 | 12,400 → 13,555 |
| RSA-issued leaf | 12,924 → 10,949 | 12,484 → 13,639 |
| GTS WE1 | 18,711 → 14,081 | 16,440 → 18,465 |
| GTS WE2 | 18,711 → 14,081 | 16,440 → 18,465 |
| Let’s Encrypt YR1 | 19,638 → 15,008 | 12,784 → 14,722 |

Across the six bundles, 65 self-issued roots used 65 combined
calls for 81 RDNs per CPU model. Overall native calls held at four
per root and six per leaf or intermediate. The intermediate
certificates come from [TLS Tester](../../../../apps/tls-tester/certs).
Each had two names with three attributes apiece. The linked probe
compared the decoded objects and owned bytes at all four input
alignments, also forcing the first and second name calls to fail
independently with overwritten output storage.

On PXA255 the builds agreed on 8,768 altered or truncated inputs
(5,977 rejected and 2,791 parsed), 186 name variants (114 rejected and
72 parsed), 132 extension variants and 24 forced failures apiece
for the name and extension commands. These tests check parsing and
error handling. A parse success alone does not establish trust.
The variants include multi-valued sets, non-ASCII and invalid UTF-8,
BIT STRING restrictions, lengths above the 503-byte standalone
hash limit, and names with 32 or 33 RDNs. The host and ARM oracle
suites also compare 229 native cases against independently encoded
spans and Python SHA-256, including unaligned reads, padding boundaries
and the 32,767-byte maximum.

[Root counts and call totals](linked.csv)

## Reproduce the comparison

Run `make check` and `make -C library profiles` for both `ece9f4c` and
the candidate. Save the two `library/build/palm` directories separately.
Set `old` and `new` to the absolute paths of those copies. Run the
following from the candidate repository with Python 3.12, OpenSSL,
the Palm toolchain on PATH and `uc` pointing to Python with Unicorn
2.1.4. Export `CP_UARM`, `E2_SESSION` and `TX_SESSION` for the local
emulator and session images. Use a quiet host with no other cp-uarm
instances. Keep the temporary directory private since it contains
generated keys, session images and backups.

```sh
make -C library test-arm ARM_TEST_PYTHON="$uc"
study=library/bench/baselines/2026-12-14-arm-dn
profile="$study/../2026-12-11-arm-pem/trust.py"
paired="$study/../2026-12-14-arm-trust/paired.py"
work="$(mktemp -d)"
python3 -B "$profile" "$work/trust" prepare "$old/PalmTLSArm.prc"
python3 -B "$profile" "$work/trust" baseline "$old/PalmTLSArm.prc"
python3 -B "$profile" "$work/trust" candidate "$new/PalmTLSArm.prc"
python3 -B "$profile" "$work/trust" check
python3 -B "$paired" --baseline "$old/PalmTLSArm.prc" \
  --candidate "$new/PalmTLSArm.prc" --emulator "$CP_UARM" \
  --e2 "$E2_SESSION" --tx "$TX_SESSION" --output "$work/pair"
```

For the three-RDN fixture, change only the request subject and the
OpenSSL CA policy in a temporary generator. Run the same P-256 test
with that generator. Each paired command accepts `--check` to verify
the saved launches again.

```sh
sed -e '/^commonName=supplied/i\
countryName=supplied\
organizationName=supplied
' -e 's|/CN=|/C=CA/O=PalmTLS/CN=|' library/bench/handshake-server.py > "$work/names.py"
sed -e 's|^BENCH = .*|BENCH = Path("library/bench").resolve()|' \
    -e 's|else BENCH / .handshake-server.py.|else Path(__file__).with_name("names.py")|' \
    "$paired" > "$work/paired-names.py"
python3 -B "$work/paired-names.py" --baseline "$old/PalmTLSArm.prc" \
  --candidate "$new/PalmTLSArm.prc" --emulator "$CP_UARM" \
  --e2 "$E2_SESSION" --tx "$TX_SESSION" --output "$work/multi" --fixture p256
```

The linked probe accepts the generated PEM bundles followed by DER
leaves and intermediates. For all six rows of root inputs, also insert
the RSA-4096 bundle and P-384 root from the
[earlier decoder comparison](../2026-12-11-arm-x509/decode-checks.json)
before the three-RDN bundle. Regenerating certificates can change DER
sizes and hence the counts of truncation cases and instructions.

```sh
"$uc" -B "$study/count-decode.py" "$old" "$new" \
  "$(command -v m68k-none-elf-nm)" "$work/pair/p256/fixture/trust.pem" \
  "$work/pair/mixed/fixture/trust.pem" "$work/trust/fixture/trust.pem" \
  "$work/multi/p256/fixture/trust.pem" \
  --leaf "$work/multi/p256/fixture/server.der" \
  --leaf "$work/pair/p256/fixture/server.der" \
  --leaf "$work/pair/mixed/fixture/server.der" \
  --intermediate apps/tls-tester/certs/gts-we1.der \
  --intermediate apps/tls-tester/certs/gts-we2.der \
  --intermediate apps/tls-tester/certs/letsencrypt-yr1.der
```
