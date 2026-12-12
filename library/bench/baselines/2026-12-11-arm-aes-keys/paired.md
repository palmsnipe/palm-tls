## Reproducing the paired AES-GCM timings

Use a disposable copy of the candidate checkout with the Palm toolchain,
Python 3 and the emulator prerequisites installed. Set `CP_UARM`,
`E2_SESSION` and `TX_SESSION` to the emulator and the initialized board
images. The [benchmark patch](paired.patch) repurposes the offline
self-test result fields for timing. Only use this build for the study.

```sh
set -eu
umask 077
work="$(mktemp -d)"
make bootstrap
git apply library/bench/baselines/2026-12-11-arm-aes-keys/paired.patch
lib="$PWD/library/build/palm/PalmTLSArm-TLS13.prc"
make -C library TLS_PROFILE=tls13 "$lib"
mkdir -p "$work/client"
touch "$work/client/handshake_vectors.inc"
make -C library/bench BUILD="$work/client" release-bench
for board in e2 tx; do
  if [ "$board" = e2 ]; then session="$E2_SESSION"; else session="$TX_SESSION"; fi
  python3 library/bench/run-emulator.py --release --mips 100 \
    --session "$session" --emulator "$CP_UARM" --library "$lib" \
    --prc "$work/client/PalmTLSReleaseBench.prc" --output "$work/$board"
  cat "$work/$board/results.csv"
done
```

The ARM engine and wolfSSL archive need matching
`PALM_WOLFSSL_ENABLE_ARMLET_MATH` settings. The patch checks at compile
time that the stack-local `Aes` object has the aligned 336-byte layout.

Each board runs the offline self-test twice. Each call returns four
pairs per key size. A pair uses the same linked TLS 1.3 engine for both
paths. The first batch uses the original key setup on even pairs and
native preparation on odd pairs. Each batch initializes an `Aes` object,
times 250 calls to `wc_AesGcmSetKey` each followed by the first 16-byte
`wc_AesGcmEncrypt`, then frees the object. The timer includes replacement
of the preceding cached key on iterations 2–250. Initialization and final
cleanup are outside it. The batches do not synchronize to a tick boundary.

The engine checks the expected key slot before each record and the
native command and initialization flag after it. It compares every
ciphertext and tag with the AES-128 or AES-256 all-zero test vector.
These checks run inside both timers. The client requires a passing
self-test and a complete timing profile. It uses no network connection.

For each board and key size, sum the eight measured tick counts per
mode and multiply by 10 ms, then divide by 2,000 for the mean time per
key setup and first record. At 100 Hz a single tick changes a 250-iteration
batch average by 0.04 ms.
