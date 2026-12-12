## Reproducing the one-byte read comparison

Use a disposable source copy with the Palm toolchain set up. Point
`old` and `new` at the two Full ARM PRCs, and `patch` at the absolute
path to [small-read.patch](small-read.patch). Set `CP_UARM`, `E2_SESSION`
and `TX_SESSION` as for the TLS benchmarks. Use Python with TLS 1.3.
Keep the generated private keys and session copies outside the archive.

```sh
set -eu
umask 077
work="$(mktemp -d)"
git apply library/bench/baselines/2026-12-10-arm-rsa/rsa-fixture.patch
git apply "$patch"
cat >"$work/openssl.cnf" <<'CONF'
openssl_conf = openssl_init
[openssl_init]
ssl_conf = tls_policy
[tls_policy]
system_default = benchmark
[benchmark]
Ciphersuites = TLS_AES_256_GCM_SHA384
CONF
for run in e2-baseline tx-candidate e2-candidate tx-baseline; do
  set --
  if [ -f "$work/fixture/server.json" ]; then
    set -- --reuse-fixtures
    rm -f "$work/fixture/ready"
  fi
  OPENSSL_CONF="$work/openssl.cnf" PALM_BENCH_RSA_LEAF=1 \
    python3 library/bench/handshake-server.py --port 19443 --anchors 8 \
    --group p256 --directory "$work/fixture" "$@" >"$work/$run.log" 2>&1 &
  server=$!
  trap 'kill "$server" 2>/dev/null || true' EXIT
  while [ ! -f "$work/fixture/ready" ]; do kill -0 "$server"; sleep 1; done
  if [ "$run" = e2-baseline ]; then
    mkdir "$work/build"
    cp "$work/fixture/handshake_vectors.inc" "$work/build/"
    make -C library/bench BUILD="$work/build" release-bench
  fi
  case "$run" in e2-*) session="$E2_SESSION" ;; tx-*) session="$TX_SESSION" ;; esac
  case "$run" in *-baseline) lib="$old" ;; *-candidate) lib="$new" ;; esac
  python3 library/bench/bind-release-image.py \
    "$work/build/PalmTLSReleaseBench.prc" "$lib" "$work/$run.prc"
  python3 library/bench/run-emulator.py --network --release --mips 100 \
    --emulator "$CP_UARM" --session "$session" --handshake-fixture "$work/fixture" \
    --library "$lib" --prc "$work/$run.prc" --output "$work/$run"
  kill "$server"
  wait "$server" || true
  trap - EXIT
done
```

Use `1000 * read_ticks / frequency` in each results.csv. Each run has
15 observations across five cold, warm and resumed triples. The client
checks every byte against the low byte of the index XOR its high byte.
The timer includes cooperative retries and byte checks.
