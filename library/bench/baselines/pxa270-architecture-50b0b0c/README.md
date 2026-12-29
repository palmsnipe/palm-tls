# PXA270 architecture changes after 50b0b0c

Each round compares the Full ARM PRC against its immediate predecessor
in the Palm TX emulator at 100 MIPS. Two matched pairs per issuer
alternate launch order. Each of the eight launches measures five
sequences of cold full, warm full and resumed TLS 1.3 opens. Each mean
therefore covers 20 opens per build. Both fixtures have eight roots,
a P-256 leaf, P-256 key exchange and AES-256-GCM with SHA-384. One
issuer uses P-256 and the other RSA-2048.

Timing starts after TCP setup and ends at handshake completion. A cold
open includes loading after purge. A warm full open keeps the engine
loaded with resumption disabled. The local OpenSSL server independently
checks session reuse. Guest ticks are 10 ms, so small differences are
inconclusive. Fixtures are regenerated per round. Compare within each
pair of builds and avoid adding percentages across rounds.

To reproduce with the Palm toolchain from the repository root, build
each revision with `make -C library profiles`, save its
`library/build/palm/PalmTLSArm.prc` and set `old` and `new` to the
two absolute paths. Set the emulator and private session paths, use
a new private output directory and set `n` to the round number.
Only the TX session runs. Append `--check` to revalidate saved runs.

```sh
python3.12 -B library/bench/baselines/2026-12-14-arm-trust/paired.py \
    --baseline "$old" --candidate "$new" --emulator "$CP_UARM" \
    --e2 "$E2_SESSION" --tx "$TX_SESSION" --board tx --repeats 2 \
    --anchors 8 --port "26${n}43" --output "$work/b$n"
```

## 1. Reuse positive protocol discovery results

An OS 5 library instance remembers the protocols found in its installed
PRC across engine purges and switches. A miss retries discovery. A
capabilities query refreshes the bits and the last close releases them.
Random readiness stays dynamic. The loader still checks resources.
The resident test exercises cold starts, switching and lookup failure.
[Mean cold, warm and resumed opens](round-1/comparison.csv) went from
128 to 127.5 ms, 61.5 to 61.5 ms and 41.5 to 41.5 ms.

## 2. Group relocations by source bank

The [packaged loader probe](banks.csv) traced the Full TLS 1.3 cold load
on PXA270 through engine entry. Including the startup check, native
transitions fell from 26 to 6. Guest instructions fell from 2,804 to
1,751 and ARM instructions from 94,207 to 92,616. The guest stack grew
from 690 to 714 bytes and native stack fell from 160 to 120 bytes.
Peak scratch remained 64,633 bytes. Every relocated image matched.
The probe covers four profiles on three CPU models and tests unavailable
acceleration, incorrect self-test output, storage fallback and an error
after a partial write.

Set `a` and `b` to directories holding the four ARM PRCs from rounds
one and two. Run in the Unicorn test environment.

```sh
python3 -B library/bench/baselines/pxa270-architecture-50b0b0c/count-banks.py "$a" "$b"
```

[Paired TX opens](round-2/comparison.csv) averaged 129.5 to 129 ms
cold, 63.5 to 61.5 ms warm and 42.5 to 42 ms resumed. Only cold opens
run this loader. The larger movement in the warm control illustrates
the uncertainty in such small differences.

## 3. Pass SHA-2 blocks by address

The 12-byte descriptor for command 30 replaces three Palm memory
traps per SHA-256 batch and six per SHA-384 or SHA-512 batch.
Each still takes one ARM call. The ARMlet reads all input before
updating the chaining state. Batch limits, the inline commands and
the software fallback remain available. Startup tests add one call
for each supported state size. The ARM oracle compares the inline
and direct paths at every supported batch size and four alignments,
including overlapping input and state, and rejects malformed descriptors.

[Paired means](round-3/comparison.csv) went from 128.5 to 128 ms
cold, 62.5 to 60.5 ms warm and 41.5 to 41 ms resumed.

[Linked transcript measurements](pace.csv) show that preparing a
301-byte transcript split over two updates still needed two native calls.
The SHA-256 setup took zero memory traps instead of six. SHA-384 used
zero instead of twelve. The later snapshot and HMAC use separate paths.
The probe checks the result against the existing reference and includes
disabled and failed native operations.

Place `armc0001.bin` and `arm/library-tls13.elf` together in each input
directory under their base names. Set `a` and `b` to the round two and
three directories, respectively.

```sh
python3 -B library/bench/baselines/pxa270-architecture-50b0b0c/count-pace.py \
    "$a" "$b" "$(command -v m68k-none-elf-nm)"
```

## 4. Read the server handshake in larger chunks

A per-session receive buffer lets the dedicated ARM TLS 1.3 client
serve wolfSSL's small header and body reads from a single NetLib read.
The buffer costs 2,056 bytes per opening session. It is released when
the handshake finishes and buffered bytes have drained, or on cleanup.
If allocation fails, the session uses the original direct callback.
Pinned sessions keep their own I/O policy.

In a separate profiled run the [network phase](network.csv) went from
14 calls to 3 for full handshakes and from 10 to 3 for resumptions.
These counts include sends. They depend on how the server flight is
split. The [unprofiled means](round-4/comparison.csv) moved from 126
to 125.5 ms cold, 61 to 61 ms warm and 41.5 to 41 ms resumed.

To check network calls, use `library/bench/run-handshake.py` with
`--anchors 8 --mips 100 --runs 1 --port 26453` and an OpenSSL configuration
selecting `TLS_CHACHA20_POLY1305_SHA256`. Use the same initialized TX
session, port and fixture for both revisions (`--reuse-fixture` on
the second). Compare phase 0 network calls only. Post-handshake I/O
is separate. The 30 opens per build and the hostname, invalid CA,
purge, cancellation, cooperative isolation and TLS 1.2 checks passed.

## 5. Share owned trust bytes

The dedicated ARM TLS 1.3 engine shares immutable trust bytes between
the parsed anchor cache, contexts and tickets. Caller bytes are still
checked on each open. Mutable signer lists remain independent. Matching
a ticket against the already checked snapshot avoids a second comparison.
The lifecycle test covers same-length changes, independent slots,
eviction, stale dates, allocation failure and release of all references.

When a context, its ticket and the parsed cache hold the same N-byte
bundle, their payload allocation falls from 3N to N + 4 bytes. For
a 4,560-byte bundle this saves 9,116 bytes, excluding allocator metadata.
A sole owner pays four extra bytes for the reference count.

[Paired means](round-5/comparison.csv) went from 125.5 to 124 ms cold,
62 to 61 ms warm and 41 to 40 ms resumed.

All five rounds passed `make check` and `make -C library test-arm` on
TI925T, PXA255 and PXA270. The Full ARM PRC grew from 720,045 to
721,073 bytes. All three standalone 68K profiles retained identical
resources. The measured reductions in trap counts and retained bytes
are clearer than the timing changes. Every per-round mean difference
was below one tick and no pooled median changed.
