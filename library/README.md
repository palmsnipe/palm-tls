# Palm TLS shared library

PalmTLS is distributed as mutually exclusive Palm OS system-library PRCs for
68K and ARM devices:

- `PalmTLS68K.prc` supports Palm OS 4+ and runs entirely as 68K code.
- `PalmTLSArm.prc` supports ARM-based Palm OS 5+ devices. Its shared-library
  traps remain 68K-compatible while multiprecision multiply/square, complete
  P-256 scalar multiplication, and SHA-256 compression execute as a native
  ARMlet through `PceNativeCall`.
- The Browser profile is available as a source build. It negotiates TLS 1.2 or 1.3
  for a CA-verified client provisioned with host randomness. Its broader
  certificate support includes SHA-384, P-384 and RSA-4096.

The ARMlet uses a shared ARMv4T integer baseline for older TI925/ARM925T and
newer ARM926/XScale cores. CPU models are checked before native execution;
unknown or older cores retain the existing 68K implementation. GHASH,
P-256 inversion and ECDSA verification order optimizations are shared across supported ARM devices, without
additional processor-specific PRCs. See [ARM.md](ARM.md) for the exact policy.

All profiles install internally as `Palm TLS` with creator `PTLS` and expose
the same public API, so they cannot and need not coexist. Install the variant
appropriate for the device, then load it from applications with `SysLibFind`
or `SysLibLoad` and the API in `include/palm_tls.h`.

The library accepts an already-connected NetLib TCP socket. It provides SNI,
explicit TLS 1.1/TLS 1.2/TLS 1.3 selection, encrypted send/receive, hostname and certificate-date
verification, caller-supplied DER/PEM trust anchors, exact-peer trust, and an
explicitly unverified diagnostic mode. It intentionally does not implement
DNS, TCP connection setup, HTTP parsing, or a built-in root store.

The modern profile offers ECDHE/ECDSA and ECDHE/RSA TLS 1.2 suites with
P-256 and AES-128-GCM/SHA-256. The Full and Modern ARM TLS 1.2 engine
verifies RSA/SHA-256 and RSA/SHA-384 certificate signatures with issuer
keys up to 4096 bits. SHA-384 certificate verification uses the same
AES-128-GCM/SHA-256 cipher suites.
For example, an application can trust GTS Root R1 and verify a server-supplied
WR2 intermediate without adding WR2 to its CA store.

The 68K TLS 1.3 client sends an X25519
initial key share and supports P-256 when the server requests it.
TLS 1.3 offers AES-128-GCM/SHA-256. On ARM, TLS 1.3 sends a P-256 key share,
offers ChaCha20-Poly1305 first, and verifies certificate chains that use
RSA-4096 or P-384/SHA-384.
See [ARM.md](ARM.md).
The isolated TLS 1.1 engine instead enables static RSA key exchange,
AES-CBC, SHA-1, and the legacy MD5/SHA-1 PRF. TLS 1.1 is obsolete and should
only be selected to interoperate with a known legacy service. The Palm entropy
adapter is not a modern CSPRNG.
Unverified mode provides encryption but no server authentication and must not
be used for sensitive traffic.

Consumer applications include `include/palm_tls.h`, load creator `PTLS` as a
system library, call `PalmTlsLibOpen`, and pass an already-connected NetLib
socket plus `palmTlsProtocolTls11`, `palmTlsProtocolTls12`, or
`palmTlsProtocolTls13` to
`PalmTlsLibExchange`. PalmTLS provides bounded-buffer and streaming
operations plus incremental sessions:
`PalmTlsLibSessionOpen`, `PalmTlsLibSessionWrite`, `PalmTlsLibSessionRead`, and
`PalmTlsLibSessionClose`, with cooperative handshake/I/O and explicit
cancellation. The streaming operation decrypts
into a reusable 1 KiB library buffer and calls the application's sink once per
chunk, so file size is not limited by the Palm dynamic heap. The sink may write
to VFS, a Palm record database, or a small parser-owned buffer; returning a
nonzero value aborts the request and reports that value as `sinkError`.
The examples under `../examples/network` demonstrate incremental-session
use without depending on a particular application.

The TLS 1.3 engine also supports Ed25519 client certificates, SHA-256
certificate pins, ALPN negotiation, and on-device identity generation
through the pinned session API. These calls require a usable seed. Clients
can opt into experimental stylus seeding, which survives app relaunch within
the same system boot. A Palm reset requires a new drawing. See
[API.md](API.md) for the capability flags and emulator test build.

PalmTLS includes a deterministic, network-free native-ARM self-test and
per-protocol timings for engine load, P-256 key generation, shared-secret
calculation, and signature verification.

The complete API contract, lifecycle, error model, cooperative state handling,
and cache rules are documented in [API.md](API.md). Small consumers that are
compiled against the Palm SDK are in [../examples/network](../examples/network).
The native boundary, byte order, fallback, and remaining work are documented in
[ARM.md](ARM.md).

Up to two TLS sessions using the same protocol may be active at a time. The
selected protocol engine is shared and kept relocated and initialized after a
request, so overlapping and repeated connections avoid duplicate engine loads.
Opening a different protocol waits until both slots are idle, then replaces
the engine. `PALM_TLS_SESSION_ALLOW_RESUME` keeps one resumable session in each
slot. A later connection in that slot reuses it only when the host name,
verification mode, and trust-anchor fingerprint all match.
`PalmTlsLibPurgeCache` releases the engine and both slots' resumption state. It
also forcibly releases opening or active sessions, so applications can use it
to recover after an unsuccessful close or cancel.

Initialize every parameter and result structure to zero, set its `structSize`,
and check both the trap's Palm `Err` return and the result `status`. Applications
must test the capability bits they require. The library permits two active or
opening sessions on the currently loaded protocol. The one-shot exchange calls
remain synchronous; sessions may instead be advanced cooperatively. The
caller still owns DNS, the connected socket, UI event policy, HTTP framing,
output storage, cancellation policy, and cleanup.

For a downloader, the sink must handle short writes and return the VFS or
database error if a chunk cannot be stored. Set `responseLimit` to an explicit
application policy, not available RAM. TLS streams raw HTTP bytes, so a useful
download app must parse the status and headers, decode chunked transfer framing,
follow redirects deliberately, and send `Accept-Encoding: identity` unless it
also implements content decoding. Do not write HTTP headers into the destination
file.

The full PRC contains three compact protocol-specific engines behind the same
API and loads only the selected engine. Compact profiles omit unused engines
entirely. Each engine has three code-only segments in storage and one
code/data segment in dynamic RAM. The ARM library requests temporary
storage-heap feature pointers for code. If a segment cannot use a feature,
the loader releases the partial allocation and keeps all code segments in a
temporary resource database. The 68K library uses the resource database.
TLS 1.3 uses an extra read-only segment for Ed25519 and 68K X25519. This keeps
every resource below Palm's 65 KB safety limit while leaving enough dynamic
heap for a TLS 1.3 handshake. The relocated resources remain resident until the library closes,
the protocol changes, or the caller purges the cache.

For cooperative operation, open with
`PALM_TLS_SESSION_COOPERATIVE`; if the handshake returns
`palmTlsStatusWouldBlock`, call `PalmTlsLibSessionHandshake` again with a short
timeout. `PALM_TLS_IO_COOPERATIVE` reports the same status instead of turning
an exhausted read/write timeout into a hard failure. The application can
process events between steps and call
`PalmTlsLibSessionCancel` to release an opening or active session immediately.
CPU-heavy public-key work inside one wolfSSL step remains synchronous, but
network waits and the transfer loop are cooperative.

Build and validate with:

```sh
make -C library test
```

The `test` target rebuilds and validates the profiles sequentially, so a
compact PRC cannot remain stale after shared PalmTLS code changes. The Full
profile is built last to leave the default intermediate resources selected.

Release packages contain these profiles:

```text
PalmTLS68K.prc / PalmTLSArm.prc                 TLS 1.1 + 1.2 + 1.3
PalmTLS68K-Modern.prc / PalmTLSArm-Modern.prc   TLS 1.2 + 1.3
PalmTLS68K-TLS13.prc / PalmTLSArm-TLS13.prc     TLS 1.3 only
```

Build one profile directly with `TLS_PROFILE=tls13`, `modern`, `browser`, or `full` and
the `test-prc` target.
The ARM PRCs range from approximately 347 KiB for TLS13 to 684 KiB for
Full. Applications discover the protocols actually packaged through
`PalmTlsLibGetCapabilities`; requesting an omitted protocol is rejected as a
bad parameter. Because every profile has the same Palm database identity,
install exactly one.

The ARM variant accelerates common big-integer multiplication/squaring, the
complete P-256 scalar multiplication used by TLS 1.2 and TLS 1.3 ECDHE/ECDSA,
ECDSA double-scalar verification, SHA-256 compression, AES-128/256-GCM, and
ChaCha20-Poly1305 record protection. TLS protocol
control, parsing, networking, and memory management still execute in PACE as
68K code, so this remains a hybrid rather than a fully native wolfSSL port. See
[ARM.md](ARM.md) for ABI, fallback, and offline benchmark details.

For end-to-end 68K TLS tests in CloudpilotEmu, set the emulator's
**Overclock** control to at least 8x. Keep the existing m515 development
session at 512x for practical public-site tests. At the original CPU speed,
public-key operations can exceed server handshake deadlines even when the
protocol implementation is correct. The overclock control is preferred over a
whole-emulator speed multiplier because it preserves Palm OS timer and
peripheral timing.
