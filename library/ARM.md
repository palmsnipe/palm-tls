# Palm OS 5 ARM variant

`PalmTLSArm.prc` is a hybrid Palm OS 5 build. Palm applications and system
library dispatch remain 68K code, preserving the `PTLS` API used by Palm OS 4+
consumers. Hot multiprecision multiplication/squaring, P-256 scalar
multiplication, public-key validation, projective mapping and ECDSA order
arithmetic, RSA public exponentiation, SHA-2 compression, and AES-GCM/ChaCha20-Poly1305 record
protection execute in a native ARMlet through the SDK's `PceNativeCall` trap.

## Runtime path

1. PalmTLS checks `sysFtrNumProcessorID` against its supported ARMv4T-or-newer
   CPU models before executing native code. Unknown/older models retain 68K math.
2. For V2 relocation tables, the resident loader briefly locks `armc:1`
   and tests the relocation command on two local addresses. If the lock or
   test fails, the loader uses the existing 68K relocation loop. A prior
   ARM self-test failure also selects that loop. Legacy tables stay on 68K.
3. The loader releases its lock. The selected TLS engine then locks
   `armc:1` independently and allocates one reusable request buffer.
4. wolfSSL's TFM `fp_mul`/`fp_sqr`, P-256 scalar multiplication/validation/order preparation,
   and AES-128/256-GCM hooks marshal operands through that buffer.
   SHA-2 compression passes a 12-byte descriptor with pointers to
   the caller's chaining state and input blocks. The ARMlet reads
   all input before updating the state in place.
5. The ARMlet performs carry-safe bignum multiplication (packing 16-bit TFM
   digits into 32-bit words), SHA-256's 64-round compression function, P-256
   Montgomery/Jacobian scalar multiplication and Jacobian-to-affine mapping,
   or whole-record AES-GCM encryption/decryption and authentication.
6. Before normal use, bignum multiplication, P-256 key generation,
   unmapped generator multiplication and affine mapping, P-256 point
   validation with valid/off-curve/out-of-range inputs, SHA-256 of
   `abc`, NIST AES-128/256-GCM vectors and a P-256 order-arithmetic vector run as native known-answer tests without
   networking.
7. Failed tests disable the affected acceleration. RSA public exponentiation
   has a separate test on first use and falls back to wolfSSL on failure.

The buffer is reused because allocating once per multiply would erase much of
the native-code benefit and fragment Palm's dynamic heap. Palm OS serializes
system-library trap calls, so the buffer remains private to one TLS step even
when two session state machines are interleaved.

The OS 5 resident code checks each V2 source bank and calls the ARMlet
once with its relocation groups and the runtime bank addresses. The
ARMlet checks each group, target and offset before applying it. A failure
during relocation aborts the load and discards the partial copy. The
loader writes each completed storage bank once. No relocation buffer
survives the load.

Resident session calls use Palm OS memory traps to clear results and copy
parameters. The resident library remembers positive protocol lookups
across engine purges and protocol switches. A miss retries resource
discovery and the last close releases the cache. Loading still validates
the actual resources.
[Loader and session benchmarks](bench/baselines/pxa270-architecture-50b0b0c/)

AES-GCM acceleration tracks one wolfSSL `Aes` object per direction for each
of the two session slots. The dedicated ARM TLS 1.3 engine allocates 759
bytes of nonmoving Palm heap at key installation. Other engines allocate
on the first eligible record. Up to four allocations can coexist per engine
(3,036 bytes plus allocator overhead). If allocation fails during setup,
the first record retries. If that allocation fails, the ARMlet prepares
the key in the request on each record until the next key installation.
Additional objects beyond the four slots use wolfSSL's 68K implementation.
Replacing or freeing a key, disabling ARM, and shutting down the engine
erase and release the corresponding native material.

P-256 public-key validation preserves X/Y sign and canonical range checks,
affine Z, and the curve equation. Only the built-in P-256 public path bypasses
curve loading; the internal equation-only hook requires exact P-256 parameters
and leaves caller infinity/order/private-key checks intact. Unsupported domains
or unavailable/disabled acceleration use the original code. The request is
read-only and unknown native statuses trigger fallback. Startup qualification
also runs positive and negative checks through the real wolfSSL API; failures
disable acceleration. The public library ABI does not change.

## Clearing temporary buffers

On ARMv4T, `ClearSecret` uses volatile assembly to clear key copies
and temporary buffers used by the record ciphers, hashes and integer
arithmetic. It aligns the destination with up to three byte stores,
then clears 32 bytes per iteration with three grouped stores. It
writes the final 0–31 bytes without reading the buffer or writing
past its end. This saves a fixed amount of work for each buffer,
which matters most on short records.
[Instruction counts and bounds checks](bench/baselines/2026-12-11-arm-clear)

## ChaCha20-Poly1305

The ARM TLS 1.3 engine also supports the `TLS_CHACHA20_POLY1305_SHA256` cipher
suite. It lists it first, so a server that follows the client's order will
choose it. The 68K engines and the TLS 1.2 engine do not offer it.

The ARMlet encrypts or decrypts a whole record in one call. The request holds
the cipher state and the addresses of the record and its header. The ARMlet
works on the record where it is, without copying it. When decrypting, it
checks the tag first. A record with a wrong tag is left as it was.
The copied cipher state is erased after use, including authentication and
length errors. Temporary ARM key, keystream and authenticator buffers are
also cleared using volatile stores.

The ARM ChaCha20 block interleaves two independent quarter-rounds and runs
two double rounds per iteration. It folds the final rotations into the
addition of the original state and clears the four spilled state words.
Aligned buffers use four-word loads and stores. If the input and output
have the same nonzero offset, the ARMlet handles the edges bytewise and
shifts the keystream to process the middle 60 bytes as aligned words.

Poly1305 uses four 32-bit words and a short high limb. Clamping lets it
fold high products into the lower words as it multiplies. The ARMv4T
loop keeps the accumulator in registers between blocks. For unaligned
input, it reads three aligned words and combines them with the leading
and trailing bytes, staying within the 16-byte block. A partial final
block uses 16 bytes of zero-padded stack space. AAD and ciphertext
are padded separately. Sealing an aligned 16 KiB record now takes
about 16 ARM instructions per byte in Unicorn.
[Poly1305 checks, paired timings and TLS transfers](bench/baselines/2026-12-11-arm-poly1305)

AES-GCM uses secret-dependent table lookups. ChaCha20-Poly1305 avoids those
lookups, but XScale multiplication can terminate early based on secret
Poly1305 operands. Emulator instruction counts cannot establish constant-time
execution on hardware.
[Intel XScale manual, section 11.2.4](https://www.dpeddi.com/_media/en:phones_handhelds:pxa-user-manual.pdf#page=161)

At startup, PalmTLS checks it against a known result from RFC 8439. The
cipher is offered only if that check and the other ARMlet checks pass. If the
ARMlet is turned off later, wolfSSL's own 68K code handles the records.

## Build and ABI

Clang compiles a roughly 60 KiB freestanding ARMv4T code image, including the
generated fixed-base P-256 table. `ARM_CC` defaults to `clang` and may be
overridden when necessary:

```sh
make -C library ARM_CC=/path/to/clang
```

The same build rule uses Apple Clang from the Xcode Command Line Tools on
macOS and upstream LLVM Clang on Linux. It always passes
`--target=armv4t-none-eabi`, `-mcpu=arm7tdmi`, `-march=armv4t`, and the freestanding
options explicitly, so it does not depend on the host's default architecture
or system headers. The 68K portions continue to use the Palm toolchain's
`m68k-none-elf-gcc`; GCC is not used to compile the ARMlet.

The ARMlet linker resolves internal calls and PC-relative constants, rejects
unsupported or external relocations and build attributes requiring newer
instructions, floating point or Wireless MMX, packages the result as `armc:1`, and
verifies that the resource is word-aligned and present only in the ARM PRC.
`PalmTLS68K.prc` contains no native resource.

The same `PalmTLSArm.prc` accelerates the older TI ARM925/ARM925T and newer
ARM926EJ-S/XScale devices. There are no processor-specific PRCs or native
backends. CPU selection is an allowlist of the SDK's ARM720T, ARM7TDMI, ARM920T,
ARM922T, ARM925, XScale, ARM925T and ARM926EJ-S models, ignoring revision bits.
Unknown models, ARM710A and StrongARM fall back before the first native call.
The shared integer implementation uses no ARMv5-only instructions, hardware
floating point or coprocessor extensions. Compiler flags are checked against
the packager's instruction-set attribute policy before the ARM image is written.

The ARMlet decodes shared numeric fields in Palm's big-endian byte order.
Native ARM is little-endian. Aligned inputs can use word loads with explicit
byte reversal where needed, while unaligned inputs use byte loads. Compile-time
assertions bind the bridge to the current 16-bit TFM digit size and 264-digit
capacity.

## Scope

The ARM variant moves each complete P-256 operation across the architecture
boundary as one call. General points use a signed five-bit window with
16 odd multiples. Generator multiplication uses four interleaved signed
six-tooth comb tables of 32 affine points each. The first digit initializes
the accumulator. Eleven windows need 10 doublings and 43 mixed additions.
Both paths choose the odd representative of the reduced scalar and negate
the result for even inputs. They scan every row in order and use conditional
register moves to retain the matching coordinates. The tested valid scalars
followed identical control flow and memory addresses within each path.
Operand-dependent multiplier timing on real XScale processors remains a
separate consideration.
[Signed comb bounds, traces and timings](bench/baselines/2026-12-11-arm-p256-comb)

For key generation on the built-in P-256 curve, wolfSSL still draws
40 bytes from the connection RNG. Command 21 reduces the first 256 bits
modulo the group order, then shifts in the remaining 64 bits one at a
time. Each step needs at most one subtraction because the previous
residue was below the order. The ARMlet uses a mask to restore the order
when needed. It returns the private scalar and both affine coordinates
from the same generator multiplication. A zero residue gives infinity
and leaves the output untouched.

The TLS 1.2, TLS 1.3 and Browser bridges import the three 32-byte results
and set Z to one. They erase the request's sample and output after the
call. If acceleration is unavailable or an import fails, wolfSSL uses
the original sample in its ordinary scalar and public-key routines.
The stack sample is cleared on both success and failure. The startup
test uses the largest 320-bit sample congruent to one modulo the order
and checks for scalar one and the generator.
[Key generation measurements and fallback tests](bench/baselines/2026-12-11-arm-p256-keygen)

For TLS key agreement on the built-in P-256 curve, wolfSSL validates the
peer during import. The bridge sends the affine peer and private scalar
to command 1 with mapping enabled. It checks the returned pair for
infinity, copies the 32-byte big-endian X coordinate and clears the
staged scalar and both output coordinates. A finite point with X equal
to zero remains valid. The handshake profiler includes mapping in the
multiply phase for this call.

The fast path requires the built-in curve descriptor, a configured RNG,
an affine peer with in-range coordinates and at least 32 output bytes.
Unsupported inputs and native failures use the existing wolfSSL path.
The mapped call uses the same native private multiplication and inversion
as the previous two calls. It avoids allocating generic curve parameters
and a result point. [Agreement measurements](bench/baselines/2026-12-10-arm-agreement)

For a general point Q, the ARMlet builds Q, 3Q, …, 31Q by repeatedly
adding 2Q at a shared Jacobian Z. Each new row stores the ratio of
successive Z values. A backward pass converts all rows to affine form
with one inversion and no separate product array. The table depends
only on the public peer. Before reading the scalar, the ARMlet uses
binary extended GCD to invert the final table Z modulo the field
prime. For a Montgomery input zR it starts the coefficient at R²,
giving R²/(zR) = R/z. A zero doubling Z or zero difference between
successive X inputs stops table construction before the inverse.

The ARMlet reduces the scalar modulo the group order n and selects
the odd representative k or n−k with a mask. Starting at Q, it performs
51 rounds of five doublings and one addition. Every round scans all
16 rows and applies the digit sign with a mask. A final masked Y
negation accounts for the choice of n−k. Zero modulo n gives infinity
and leaves the output untouched.
[Signed windows, exceptional cases and timings](bench/baselines/2026-12-11-arm-p256-window)

ECDSA verification dispatches its complete
`u1*G + u2*Q` operation as one native call. Its public scalars share one
257-doubling schedule. The generator uses width-7 signed digits and a
precomputed affine table. Other points use width-5 digits and cache Z squared
and Z cubed for each table entry. The variable-time verifier operates on
the public signature, digest and key. Keeping the Jacobian additions and final affine
conversion native avoids the generic 68K projective addition and inversion,
which otherwise trigger hundreds of architecture crossings. When wolfSSL
requests an unmapped single-scalar result, the ARMlet returns its
Montgomery-domain Jacobian coordinates directly. wolfSSL's following
`ecc_map_ex` call sends that same point back for inversion and affine conversion
in one native call, instead of performing every field multiplication across the
68K/ARM boundary. The bridge records the exact pending point, so ordinary
P-256 points in wolfSSL's normal representation cannot be mistaken for raw
ARMlet coordinates.

ECDSA verification prepares `w=s^-1 mod n`, `u1=e*w mod n` and `u2=r*w mod n`
in one additional native call. Order arithmetic has its own 8-by-32-bit
Montgomery reducer because the group order `n` differs from the field prime
`p`. The same ARM binary inverse used for the peer table takes modulus
`n` and initial coefficient one for public signature `s`. It keeps all
eight limbs in registers across consecutive shifts. This routine is
variable-time and accepts only public inputs.
All inputs and outputs retain the byte-safe big-endian request ABI. The bridge
marshals every input before writing results, preserving wolfSSL's aliased
`u1=e` and `u2=w` buffers.
[Public inversion tests and timings](bench/baselines/2026-12-11-arm-p256-public-inverse)

For built-in P-256 verification, the ARMlet compares the public signature
directly with the Jacobian result. It checks whether `X` equals `r*Z^2` or,
when `r+n < p`, `(r+n)*Z^2` in the field. This avoids the final inversion
and affine coordinate conversion. Unsupported inputs and the point at
infinity retain the existing affine verification path. Builds enabling
`WOLFSSL_CHECK_VER_FAULTS` retain the previous verification checks. Native
execution errors propagate rather than falling back with partially written
aliased outputs. DER parsing, signature range checks and final comparison
remain in wolfSSL.

The ARM TLS 1.3 engine updates only the cipher suite's transcript hash after
the final ServerHello. It keeps both hashes through negotiation, including
HelloRetryRequest and ticket binders. The SHA-384 and SHA-512 compression
path batches up to four 128-byte blocks per native call and falls back to
wolfSSL's software implementation if the native self-test or request fails.
The [ARMv4T compression loop](arm/sha512_arm.inc) keeps four 64-bit working
words in register pairs. Two rounds swap their roles and restore the
original register layout. After each group of 16 rounds, the routine either
finishes the block or expands the next 16 words in place. Unaligned input
uses byte loads. The routine clears its 192-byte workspace before returning.
The same loop handles the inner and outer hashes in HMAC-SHA384.
[Compression timings and stack use](bench/baselines/2026-12-10-arm-sha512)

SHA-256 batches up to eight 64-byte blocks per ARM call. The ARMv4T routine
keeps the eight working words in registers. It processes the first 16 rounds
directly, then makes three passes over a 16-word circular schedule for the
remaining 48 rounds. Each round reuses the previous round's XOR for the
majority function and folds rotations into additions. The routine erases
the schedule before returning.

The standard ARM TLS 1.3 engine performs each short HKDF extract or
single-block expansion in one native HMAC call. SHA-256 accepts keys up
to 64 bytes and messages up to 119 bytes. SHA-384 accepts keys up to
128 bytes and messages up to 111 bytes. The message limit includes the
one-byte counter on expansion. The two paths share key and message
packing and clear the padded blocks, hash state and request copies.
The ARMv4T implementation converts the inner pad to the outer pad
in place, processing eight aligned words per iteration.
Each digest has its own startup check. Longer requests, other digests
and failed native calls use wolfSSL's HKDF implementation.
[SHA-256 measurements](bench/baselines/2026-12-08-arm-sha256) ·
[SHA-384 measurements](bench/baselines/2026-12-10-arm-hkdf-sha384)

For TLS 1.3 Finished messages and ticket binders, the dedicated ARM
engine takes a snapshot of the SHA-256 or SHA-384 transcript without
allocating a second hash context. It copies the chaining state and
partial block into the shared request and pads one or two final blocks.
One native call finishes the snapshot and another computes the HMAC.
The original transcript remains available for subsequent messages.
The shortcut requires a consistent byte count below 512 MiB so the
bit length fits in the last four bytes of the padding.

The engine also uses the standard empty-message digest for Derive-Secret
with an empty transcript. For single-block HKDF expansions it builds
the TLS label and context directly in the HMAC request. The bridge
clears the used request bytes on both success and failure. Unsupported
lengths, disabled commands and failed calls return to wolfSSL's existing
paths. The native image and request layout are unchanged.
[Transcript checks and handshake timings](bench/baselines/2026-12-11-arm-transcript)

The dedicated ARM TLS 1.2 and 1.3 engines use two native calls for the PEM
stage of a typical public CA import. Command 22 skips aligned words until
it encounters a hyphen or NUL. It returns the exact byte offset so
wolfSSL can match the PEM footer within the original input bounds.
Inputs shorter than 64 bytes and failed calls keep the original search.
Command 16 decodes complete Base64 quartets with a byte lookup table.
wolfSSL handles the first incomplete, padded or invalid quartet and
the remaining input. Private key decoding stays on its constant-time
path. Reusing a parsed TLS 1.3 trust bundle avoids both calls.
[CA import timings and decoder checks](bench/baselines/2026-12-11-arm-pem)

Command 25 walks the 32 entries of wolfSSL's outer X.509 template in
one ARM call per certificate. This covers trust anchors and peer
certificates in the dedicated ARM TLS 1.3 engine. It checks the tags,
constructed bits, nesting, optional fields, numbered choices and
definite lengths against the enclosing boundaries. It reads the actual
Palm template and the DER buffer in place. The request has room for
384 bytes of scratch containing the offset, content index and length
of each field in Palm byte order. No new heap allocation is needed.

The bridge checks the template layout and only hands back a table
after a successful scan. The decoder consumes the borrowed table
before any other ARM call. Disabled acceleration, a layout mismatch
or a failed scan leaves the cursor and destination untouched for
wolfSSL's original parser. wolfSSL still validates and stores field
values, checks trailing data, processes extensions and verifies peers.
[Full handshakes and parser comparisons](bench/baselines/2026-12-14-arm-trust/)

Command 26 decodes the explicit X.509 extensions list in one native
call. It checks the enclosing sequences, reads each object identifier
(OID), the optional critical byte and the OCTET STRING boundaries,
and requires exact consumption of every wrapper. It returns eight bytes
per extension with offsets into the original DER buffer. The bridge
copies the table into wolfSSL's existing four-item ASN.1 workspace
before decoding any values. This keeps the remaining entries intact
if a key identifier triggers another native hash request.

The dedicated ARM TLS 1.3 engine applies wolfSSL's OID checks, duplicate
rules and value decoders in certificate order. An unrecognized critical
extension is reported after processing the remaining entries. Lists
exceeding twelve entries, unsupported encodings and failed scans use
the original template loop. The fallback decision happens before any
extension updates the certificate.
[Extension decoding and full handshakes](bench/baselines/2026-12-14-arm-extensions/)

Command 27 scans an issuer or subject distinguished name and hashes its
original DER encoding in one call. It replaces the dedicated ARM TLS 1.3
engine's separate SHA-256 call for these names. The ARMlet reads full
blocks in place, then copies the tail for padding. The 32-byte digest
includes the outer SEQUENCE tag and length. Identical issuer and subject
names on a self-issued root still need only one scan.

After the digest, the request holds the header length and attribute
count followed by up to 32 eight-byte descriptors. Each points to the
OID and value in the certificate and records the value tag. The scan
requires one attribute per relative distinguished name (RDN) and exact
SET and SEQUENCE boundaries. The bridge copies the digest. The 68K
decoder consumes the borrowed descriptors synchronously in wolfSSL's
`GetRDN`, which interprets the OID, checks BIT STRING restrictions
and stores the attribute. No further native call may reuse the request
until that loop finishes.

Multi-valued sets, non-ASCII UTF8String values, names over 32 RDNs
or 32,767 bytes, and any failed scan return to the original hash and
template parser before any attribute is stored. Attribute errors
reported by `GetRDN` propagate directly.
[Distinguished names and full handshakes](bench/baselines/2026-12-14-arm-dn/)

The dedicated ARM TLS 1.3 engine can share one immutable, library-owned
copy of the input trust bytes between the parsed anchor cache, session
contexts and their tickets. Each owner retains its own reference.
The engine still compares the caller's bytes and verification mode
on each open. Only a ticket pointing to the already matched snapshot
can skip a second byte comparison. Each context has its own mutable
certificate manager.

The dedicated ARM TLS 1.3 engine checks explicit trust anchors against
a single Palm UTC clock reading during each synchronous import. Command
28 combines the command 25 template walk with a check of both dates in
the validity SEQUENCE. A positive result uses the original DER date
references and skips two 68K date conversions. The command compares
the year, month, day and time fields directly, including both endpoints
of the interval. It handles seconds-precision UTCTime and GeneralizedTime
ending in `Z`. Two-digit years use the same 1950–2049 window as wolfSSL.

On an exact parsed-trust cache hit, the engine samples the clock again.
Command 29 walks up to 512 privately owned date pairs in one read-only
call before cloning signers or reusing a CA-store context. The engine
keeps these dates with the owned trust bytes for as long as a slot or
ticket needs them, even when another slot replaces the parsed manager.
A ticket sharing the just-checked snapshot needs no second date walk.
An older snapshot with matching bytes must pass its own date check.
Every check samples the Palm UTC clock. A successful walk is reusable
only for the same snapshot at exactly the same positive UTC second.
Any clock change in either direction triggers another walk. The 512-pair limit only
applies to the native path.

Both paths defer to wolfSSL for any unsupported date, out-of-range
clock, failed call or unsuccessful comparison. This keeps the original
error handling and retry behavior. The bridges check the Palm calendar
and cache record layouts at build time or before dispatch. They depend
on this profile's Palm time source and default wolfSSL validation
without clock skew. Peer certificate processing runs outside the
trust clock scope and keeps command 25 and wolfSSL's date checks.
[Trust import, cached dates and full connections](bench/baselines/2026-12-14-arm-native-trust/)

The remaining template loops handle one-byte ASN.1 lengths inline,
with the enclosing sequence as the limit. The full certificate
template already checks the key algorithm,
named curve and public key BIT STRING. When the decoded EC key spans
exactly the expected SubjectPublicKeyInfo, the engine copies that
encoding into owned storage without parsing it again. Other keys keep
the normal wolfSSL path. Identical issuer and subject names already
share a digest and need no digest comparison.

For key identifiers and names outside command 27, the bridge can hash
up to 503 bytes in one native SHA-256 request, including padding within
the eight-block limit of command 2. Longer inputs, disabled acceleration
and failed requests use wolfSSL's normal hash routine.
[Decoding measurements and equivalence checks](bench/baselines/2026-12-11-arm-x509)

The dedicated ARM TLS 1.3 engine keeps four successful issuer signature
checks per trust context. ECDSA/SHA-256 and RSA PKCS#1 v1.5/SHA-256
share the same space. After issuer selection, a hit requires matching
algorithms, signed certificate bytes, issuer key and signature. This
avoids repeating the public-key operation on a full handshake with the
same chain. Certificate path, dates, hostname and live `CertificateVerify`
are still checked. The dedicated TLS 1.2 engine uses the same signature
checks with four entries per session slot. It builds a new trust store
for each open and binds the cache only in CA-store mode. Neither engine
caches verification of live handshake messages. Browser is unchanged.
[Repeat full handshakes and verification controls](bench/baselines/2026-12-11-arm-rsa-cert-cache)

On ARM, the wolfSSL code running under PACE checks whether any trusted
peers are registered before decoding a single server certificate for
an exact match. With an empty peer table, normal CA verification can
parse the leaf directly. This shortcut requires peer verification,
single-threaded access and no verification callbacks. Chains with more
than one certificate and connections with a trusted peer keep the
original lookup order. The native ARM image is unchanged.
[Certificate processing and trust checks](bench/baselines/2026-12-11-arm-peer-lookup)

AES-128-GCM and AES-256-GCM use a single `PceNativeCall` per TLS record.
The 68K bridge passes the addresses of the AAD, input and output, the
96-bit nonce, tag length and aligned key context. Command 18 can prepare
the context on the first record or reuse one prepared at key installation.
Once prepared, the 756-byte context is read-only for that key. The
bridge and ARMlet erase their raw-key copies. Each record starts with a
fresh counter, tag mask and GHASH accumulator and clears its 64-byte
workspace on completion. Command 17 uses the existing request for all
816 bytes of temporary state when heap allocation fails. The streaming
START/UPDATE/FINAL command also remains available.
[NIST SP 800-38D, sections 5.3 and 7](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

In the dedicated ARM TLS 1.3 engine, command 24 expands each AES-128 or
AES-256 key once. It computes the GHASH subkey H and builds two 16-entry
tables. It returns the native cache plus a big-endian schedule and H for
wolfSSL. The bridge copies both results out of the shared request and
clears it before returning. The complete software key remains usable for
other IV lengths or after disabling acceleration. Two startup tests check
the exported final round keys and H. If either test or a setup call fails,
wolfSSL sets up the key and the first eligible record can still use the
original command 18 path. AES-192 stays on the software path.
[Key installation, record and connection measurements](bench/baselines/2026-12-11-arm-aes-keys)

For records longer than 32 bytes, the ARMlet reuses the parts of the first
two AES rounds that stay fixed as the low counter byte changes. The first
payload block uses counter 2. The first carry occurs after 254 blocks
(4,064 bytes), then every 256 blocks. At each carry the ARMlet rebuilds
the partial round state in the space that previously held the initial
counter. This state belongs to one record. The remaining mixed rounds
alternate between two sets of registers and use the 256-byte AES S-box.
The GHASH loop reads the two existing nibble tables and combines four
successive byte reductions into one word reduction.
[AES round transformations](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf) · [PXA255 and PXA270 bulk measurements](bench/baselines/2026-12-08-arm-aes-bulk)

Encryption writes directly to the destination and authenticates the
ciphertext. Decryption checks the tag before writing any plaintext, even
when the caller supplies the same buffer for input and output. Full aligned
blocks use word-wide XOR. Unaligned data and partial blocks use byte
accesses. The single-call command supports up to 65,536 bytes apiece of
data and AAD. Larger public API inputs use wolfSSL's software path.
[Single-call measurements](bench/baselines/2026-12-03-arm-aes-record) · [Per-key reuse on PXA255 and PXA270](bench/baselines/2026-12-03-arm-aes-cache)

For unpinned connections the dedicated ARM TLS 1.3 engine reads up to
2 KiB per NetLib receive during the handshake. It keeps any trailing
records in the session's receive buffer until drained. Allocation
failure leaves direct reads enabled. The buffer is released after
the handshake once empty, or on cancellation, error or close.

Protocol control, certificate policy, memory management and NetLib
callbacks run through PACE. The ARMlet assists with the certificate
decoding and trust checks described above. Unsupported AES key sizes
or nonce lengths use wolfSSL's 68K implementation.

P-256 affine output mapping uses a fixed addition chain with 255 squarings
and 12 multiplications. Its schedule is independent of the field value
and is shared by all ARM CPUs. It also handles the final map after
private scalar multiplication.
The ARMv4T multiplier keeps eight running product words in registers.
It stages the second operand in the high half of the product buffer,
then replaces it with the high product words after the last row.
Squaring accumulates each of the 28 off-diagonal products once, doubles
their sum and adds the eight diagonal squares. Both operations reduce the
full 512-bit product using the sparse P-256 prime, support in-place results
and erase the 64-byte product buffer.
[P-256 measurements and reduction details](bench/baselines/2026-12-08-arm-p256)

On ARM devices the 68K part of wolfSSL runs under PACE. Its binary integer
importer reads big-endian byte pairs directly into 16-bit TFM digits,
starting at the most significant digit. Odd lengths start with one byte,
and odd addresses require no special alignment. This avoids shifting the
entire integer for every byte and adds no native calls. The importer keeps
wolfSSL's original loop for full-capacity and truncated inputs to preserve
its error handling. [Binary import measurements](bench/baselines/2026-12-10-arm-import)

The ARM profiles also export minimal-length unsigned magnitudes directly
from 16-bit digits. This path writes the most significant byte first and
supports odd output addresses. P-256 public coordinates and generic ECDH
results no longer require a second heap copy of the integer. When the
output might overlap active digits, wolfSSL uses its original copy.
Minimal-length export remains variable-time. The separate fixed-length
constant-time exporter used by RSA is unchanged.
[Binary export measurements](bench/baselines/2026-12-10-arm-export)

Generic TFM multiplication and the wide public-key path pack both inputs
into 32-bit words once per call. The shorter operand supplies the multiplier
for each row. Its words occupy the slots where the row carries will be
written. This keeps the full product separate from the caller's buffers
until all input digits have been read, including for aliased RSA operations.
The generic request writes the full padded result and clears its workspace.
Wide requests write only significant digits.

The ARMv4T loop adds four products at a time using `UMLAL` with explicit
carry propagation, then handles up to three trailing words. Public
Montgomery reduction uses the same loop for the supported 384-, 2048-
and 4096-bit moduli. The dedicated P-256 routines are unchanged.
[Arithmetic, stack costs and TLS measurements](bench/baselines/2026-12-10-arm-rsa)

### RSA signature verification

The ARM TLS 1.2, TLS 1.3 and Browser engines can replace wolfSSL's public
`mp_exptmod_nct` with command 20 for exponent 65537. The command accepts
odd moduli of exactly 2048, 3072 or 4096 bits and an unsigned representative
below the modulus. It is variable-time and restricted to verification.
wolfSSL still handles input checks, fixed-width output, PKCS#1 v1.5 and PSS
verification. TLS 1.1 key exchange and 68K builds retain their existing paths.

The dedicated TLS 1.2 engine needs to verify RSA-4096 issuer signatures
even with a P-256 server key. A 4096-bit TFM workspace previously limited
RSA verification to 2048 bits, causing `ASN_SIG_CONFIRM_E` (`-155`) on
chains such as Gmail's WR2 intermediate signed by GTS Root R1. The engine,
wolfSSL archive and ARMlet bridge now use an 8192-bit workspace. They
share the same `fp_int` and `ecc_point` layouts. TLS 1.2 omits the unused
private RSA fields to keep the public key small.

Full and Modern also enable SHA-384 for the dedicated TLS 1.2 engine.
A P-256 server can present an RSA intermediate signed with SHA-384.
Previously this returned `HASH_TYPE_E` (`-232`). The same ARM SHA-384
compression and known-answer check used by TLS 1.3 cover this path.
SHA-384 signatures always go through the verifier. The signature cache
only accepts SHA-256. The TLS 1.2 engine keeps P-256 and AES-128-GCM.

The bridge uses the shared request buffer and runs a known-answer test once
per engine on the first eligible signature. A failed test disables this
command for the lifetime of the loaded engine. Unsupported inputs or a native
error leave the original integer intact for wolfSSL. Each eligible operation
then needs one native call, including Montgomery setup and conversion.
[Algorithm, stack use and TLS measurements](bench/baselines/2026-12-10-arm-rsa65537)

Command 20 converts the public input directly to Montgomery form by
shifting one word at a time. A reciprocal of the rounded leading two
modulus words gives a quotient estimate. Each step uses the existing
multiply-add routine and at most two corrective subtractions. The
conversion reuses the product buffer and needs no division helper.
The ARMlet then squares 16 times and multiplies by the original
input once to return the result in ordinary form.
[Conversion, stack and signature timings](bench/baselines/2026-12-11-arm-rsa-conversion)

For each square, the ARMlet computes each off-diagonal product once,
doubles the sum and adds the diagonal squares.
[RSA squaring measurements on both XScale models](bench/baselines/2026-12-11-arm-rsa-square)

TLS Tester exposes cold engine-load and handshake timings from the shared
library alongside NetLib, DNS, TCP, and HTTP phases. P-256, SHA-256 and AES-GCM
already have native paths; remaining candidates include the remaining 68K
parsing/setup work around those paths, P-256 verification arithmetic, and
measured bridge costs. A large
`Load` value includes loading, relocation, initialization and native self-tests;
it must be separated from warm requests. The repeatable host/Palm benchmark suite, calibration, CSV comparison
and emulator workflow are documented in [bench/README.md](bench/README.md).

## Validation

`make -C library test` checks known multiplication vectors, carry-heavy
64-bit and 256-bit operands, three complete P-256 scalar-multiplication vectors
(including explicit fixed-base and general-path dispatch checks), native P-256
Jacobian-to-affine mapping, double-scalar-add vectors covering signed digits and
a bit-256 carry,
SHA-256 batches of one through eight blocks and chained requests, HMAC-SHA256
and HMAC-SHA384 padding and alignment cases, HKDF counter handling and
fallback, NIST AES-GCM encrypt
and decrypt vectors, a multi-update AES-GCM vector with AAD, RFC 8439's
ChaCha20-Poly1305 example, a 1,300-byte ChaCha20-Poly1305 record at odd
addresses checked against OpenSSL, the rejection of a changed tag, ciphertext
or AAD byte, the linked
position-independent ARM image, PRC resource identity/alignment, and both Palm
library layouts. On Palm OS 5, TLS Tester calls
`PalmTlsLibRunSelfTest` during startup and displays a pass or
failure result. This invokes the real ARMlet through `PceNativeCall` and runs
deterministic P-256 ECDHE key-generation/shared-secret and ECDSA verification
vectors in each installed TLS 1.2/TLS 1.3 engine. Tampered digest and signature
checks run after the timed positive verification. It does not open NetLib or
require a network-capable Cloudpilot build.

The offline result can be checked on any ARM Cloudpilot ROM. End-to-end TLS and
timing still require a network-capable target, so the physical-device test
remains necessary after the offline test passes.

The original benchmark ran at the E2's normal 100 MIPS speed. The native
`cp-uarm` baseline completed the combined TLS 1.2 and TLS 1.3 workload in 5,645
Palm ticks (56.45 seconds). Moving ECDSA double-scalar-add and the other initial
hot paths to ARM reduced it to 2,927 ticks (29.27 seconds). Correctly routing
the 16-bit fast-math build's single-scalar P-256 entry point to ARM, together
with the generated 8-way fixed-base comb, reduced the same workload to 222
ticks (2.22 seconds): TLS 1.2 key generation/shared secret/verification took
37/41/27 ticks, and TLS 1.3 took 39/41/26 ticks. This offline measurement
still performed the final single-scalar Jacobian-to-affine conversion through
many small 68K/ARM calls. Moving the complete conversion into one ARMlet call
reduced three consecutive runs to 116 ticks (1.16 seconds); a guarded follow-up
run took 118 ticks. A representative run measured TLS 1.2 at 10/15/26 ticks and
TLS 1.3 at 11/15/27 ticks. This is about a 47% reduction in the combined
workload without changing the ARMlet's `-Os` build or emulator speed.
The offline workload excludes DNS, TCP connection, certificate parsing, server
latency, and TLS record transfer. Those costs must be evaluated using TLS Tester's real-request
phase timings on a network-capable device.
