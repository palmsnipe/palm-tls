# Native ARM trust-anchor date checks

The baseline is `9f94774`, including ARM distinguished-name parsing.
The dedicated ARM TLS 1.3 engine now checks a fresh anchor's validity
during the existing certificate scan. When a new context can reuse
an exact parsed trust bundle, it checks the whole list of cached dates
in one native call with a new clock reading. Both paths defer to
wolfSSL on an unsuccessful check. Peer certificates keep their existing
validation path. [ARM implementation and fallback rules](../../../ARM.md)

## Full TLS 1.3 connections with 32 trust anchors

The most direct test of cached trust creates a new context, reuses
parsed anchors and completes a full handshake without resuming a
session. In this case mean handshake time fell by 8 ms on the
Tungsten E2 and 9 ms on the Palm TX. A full handshake on an already
configured context skips trust import and the cached date walk.

| Mean time in ms, baseline → candidate | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Cold full, engine load plus handshake | 194.0 → 185.5 (−4.38%) | 196.5 → 190.5 (−3.05%) |
| Full, new context with parsed anchors | 85 → 77 (−9.41%) | 88 → 79 (−10.23%) |
| Full, existing context | 58 → 56 | 58 → 58 |
| Resumed, new context with parsed anchors | 50 → 41 | 52 → 41 |
| Resumed, existing context | 34 → 34 | 35 → 36 |

Cold medians fell from 190 to 180 ms on E2 and from 195 to 190 ms
on TX. Full handshakes using parsed anchors had medians of 85 → 80 ms
and 90 → 80 ms respectively. Each cold figure uses 20 opens per build
and board, combining the two cold cases. Each other row uses 10.
The clock has 10 ms resolution. Averages and medians can fall between
ticks, and small differences may reflect timing variation.

### Where the time went

| Mean time in ms, baseline → candidate | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Engine load on cold opens | 20 → 20 | 22.5 → 22.5 |
| Full cold handshake after loading | 174 → 165.5 | 174 → 168 |
| Trust setup on cold opens | 101 → 91.5 | 103 → 95 |
| Certificate decoding within cold trust setup | 62 → 58.5 | 64 → 56.5 |
| Date checks and signer cloning on full parsed-trust opens | 13 → 4 | 15 → 6 |

The phase timers overlap. The handshake includes trust setup, which
includes decoding on cold loads. On all 80 cold opens the client
converted, decoded and stored 32 anchors. Each of the 80 opens using
parsed trust performed one cache operation and no certificate imports.
Another 80 opens reused a configured context. The cache timer covers
date validation and cloning together.

The [trust profiler](../2026-12-11-arm-pem/trust.py) used the Full
ARM library, 32 P-256 anchors in an 18,304-byte PEM bundle, a P-256
leaf, P-256 key exchange and `TLS_AES_128_GCM_SHA256`. There were
two launches per build and board. All baseline launches preceded
the candidate launches. The first invocation stopped between launches
when another emulator appeared. The completed sample set was retained
and the remaining launches waited for a clear host. Every launch
started with no other cp-uarm process detected. The original checker
verified all eight runs against one fixture, the exact build hashes,
server logs, guest databases and session metadata. Checks also covered
owned trust data, wrong CA and hostname, purge, cancellation, slot
isolation and full and resumed TLS 1.2 connections.

[240 profiled opens](trust-profile.csv) · [Verification and hashes](trust-checks.json)

## Eight-anchor comparisons without profiling

The [paired runner](../2026-12-14-arm-trust/paired.py) used the Full
ARM package on the Tungsten E2 (PXA255) and Palm TX (PXA270) in
cp-uarm at a 100 MIPS ceiling. Each fixture ran four matched pairs
per board. Build order alternated. Each launch timed five cold full,
five warm full and five resumed opens. Each pair used the same local
server certificates, trust data and starting session image for both
builds. The runner checked package and ARM image hashes, device,
session and guest results against server logs, including the cipher,
key exchange group, signature scheme, ClientHello count and resumption.

The [Palm client](../../release.c) times an open from after TCP
connection until handshake completion and checks the encrypted request
and reply separately. The cold case includes a fresh engine load and
trust import after purge. The other cases reuse the configured context,
so they do not exercise the new cached-anchor command. These runs used
P-256 key exchange, a P-256 leaf and `TLS_AES_256_GCM_SHA384`. The
32-anchor profiler uses a different cipher and clock placement.
Compare the builds within each run. These are emulator measurements.
Host load and 10 ms guest timer ticks limit precision.

### Common-name-only certificates

Each combined mean covers 40 opens per build and board, split equally
between a P-256 issuer and an RSA-2048 issuer. The other seven anchors
were P-256 in both cases.

| Mean open time in ms | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 126.50 → 125.75 (−0.59%) | 134.25 → 129.50 (−3.54%) |
| Warm full | 65.50 → 65.50 | 64.25 → 62.75 |
| Resumed | 42.50 → 42.25 | 42.50 → 42.00 |
| Cold full, P-256 issuer | 123.0 → 122.5 | 134.5 → 127.5 |
| Cold full, RSA-2048 issuer | 130.0 → 129.0 | 134.0 → 131.5 |

Cold medians held at 130 ms on both boards. Three cold launch pairs
improved and five tied on E2. Six improved and two tied on TX.
In both eight-anchor experiments the launcher waited up to ten seconds
for other emulators to finish before starting a run. Four of the
32 standard launches still saw another emulator. Dropping both halves
of those pairs left six pairs on E2 and seven on TX. Mean cold time
in that subset fell by 0.79% and 2.58%, respectively. This check
samples host activity only at launch. The E2 difference is particularly
small against the timing variation.

[480 opens](samples.csv) · [Means, medians and p90](comparison.csv) · [Pairs with no other emulator detected](quiet-pairs.csv)

### Three attributes per name

The second P-256 fixture has separate country, organization and
common name attributes for each issuer and subject. Each mean
represents 20 opens per build and board.

| Mean open time in ms | E2 (PXA255) | TX (PXA270) |
| --- | ---: | ---: |
| Cold full | 125.50 → 123.00 (−1.99%) | 128.50 → 127.00 (−1.17%) |
| Warm full | 65.00 → 63.50 | 62.00 → 62.00 |
| Resumed | 42.00 → 40.50 | 41.00 → 41.00 |

Cold medians fell from 130 to 120 ms on both boards. Two cold pairs
improved on each board. The other two tied on TX, while one tied
and one regressed on E2. No other emulator was detected at the start
of any of the 16 launches. The control cases also shifted on E2.
These small changes carry less weight than the consistent reduction
when loading 32 parsed anchors.

[240 opens](multi-samples.csv) · [Means, medians and p90](multi-comparison.csv)

## Native work and build cost

A fresh anchor used four native calls in both builds. The new path
replaces the outer template call with a version that also reads the
validity interval. The cached path checks up to 512 owned date pairs
per call. It never carries a successful decision across imports.
The engine makes a new clock snapshot for each cache lookup that
needs the dates, then ends its scope before cloning any signers.
The bridge requires this profile's Palm clock, default date callback,
template and structure layouts. In particular this configuration does
not install a custom wolfSSL time callback.

The shared native image grew from 58,268 to 59,580 bytes. The Full,
Modern and TLS13 ARM packages each grew by 1,668 bytes. The largest
68K code bank in those packages now occupies 64,633 bytes. Browser
only gained the 1,312 bytes in the shared image and has no new trust
path. Resources of all three standalone 68K packages stayed identical.

[Package sizes, code banks and SHA-256 hashes](images.csv)

### Isolated date checks on cached trust

The [linked Unicorn probe](count-decode.py) exercised the actual
`PalmTlsWolfCheckAnchorDates` function on both XScale CPU models with
a converted 2026-01-01 UTC clock. The synthetic lists had 2020–2040
validity intervals and the linked engine's 80-byte cache node layout.
Counts were identical on both models. They exclude cache lookup,
clock acquisition, Palm trap internals and signer cloning.

| Cached anchors | 68K instructions | ARM instructions | Native calls |
| --- | ---: | ---: | ---: |
| 8 | 9,670 → 104 | 0 → 2,892 | 0 → 1 |
| 32 | 38,590 → 104 | 0 → 10,980 | 0 → 1 |

Guest instructions run under PACE. ARM counts include native dispatch.
These columns measure different instruction sets. The timings above
include the cost of crossing between them.

### Linked certificate imports

The same probe executed the linked 68K `ParseCert` and corresponding
native image on the PEM bundles. The counts below are totals per
bundle, with identical results on the two CPU models. All 65 anchors
took the combined date path. Full guest decoding saved 1,074
instructions per anchor with 456 additional native instructions each.

| Bundle | 68K instructions | ARM instructions |
| --- | ---: | ---: |
| Eight P-256 roots | 66,024 → 57,432 | 67,608 → 71,256 |
| RSA-2048 and seven P-256 roots | 67,448 → 58,856 | 67,668 → 71,316 |
| 32 P-256 roots | 263,700 → 229,332 | 270,630 → 285,222 |
| RSA-4096 and seven P-256 roots | 67,528 → 58,936 | 67,668 → 71,316 |
| One P-384 root | 8,646 → 7,572 | 10,453 → 10,909 |
| Eight P-256 roots with three attributes per name | 70,448 → 61,856 | 85,952 → 89,600 |

[Instruction counts, call counts and flags](linked.csv)

### Validation

On each CPU model, 50 date comparisons on import and 80 on cached
trust matched the baseline. These cover inclusive boundaries, clock
changes by one second, the two-digit year rollover, leap day,
malformed input, native errors, disabled acceleration and expired
anchors in the first, middle and final positions. Returning an error
with a stale positive flag still takes the original checks. With
no trust clock or a zero instant, the bridge used command 25 and
declined to validate the cache.

On PXA255 the shared 68K path also matched the baseline on 8,768
altered or truncated inputs (5,974 rejected and 2,794 parsed), 186
distinguished-name controls, 132 extension controls and 24 forced
failures for each of those two commands. The linked probe checks
parser outcomes, decoded objects and owned bytes. For additional
coverage it treats the three leaves and three bundled intermediates
as imports using the same clock. Those isolated counts do not
measure the peer path in a live handshake.

The host, TI925T, PXA255 and PXA270 oracles each ran 76 combined
layout and validity cases and 97 cached list cases beyond the
existing 440 certificate layouts. The checks include odd alignments,
non-contiguous nodes, invalid clock fields, the 512-node limit and
cycles. The complete project checks and all three ARM oracle runs
passed. Rebuilt package resources matched the measured images.

## Reproduction

Build `9f94774` and this candidate with `make check` and
`make -C library profiles`. Keep the two `library/build/palm` directories
in independent locations, then set `old` and `new` to those absolute
paths. The [previous comparison](../2026-12-14-arm-dn/#reproduce-the-comparison)
documents the dependencies, session variables and commands for the
32-root profile and both eight-root runs. Use the same procedure from
the candidate checkout with the following study path. The variables
`work` and `uc` refer to the private temporary directory and the Python
interpreter with Unicorn 2.1.4. Run without other emulators, and keep
the generated keys, backups and session images private.

```sh
study=library/bench/baselines/2026-12-14-arm-native-trust
make -C library test-arm ARM_TEST_PYTHON="$uc"
```

Use the indicated study directory when invoking the linked comparison.
To run it on the newly generated inputs alone, use the command below.
For the six bundles in [linked.csv](linked.csv), also insert the
RSA-4096 bundle and the P-384 root from the
[earlier decoding benchmark](../2026-12-11-arm-x509/decode-checks.json)
immediately before the three-field fixture. Generating new certificates
can change DER sizes, instruction counts and truncation counts.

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
