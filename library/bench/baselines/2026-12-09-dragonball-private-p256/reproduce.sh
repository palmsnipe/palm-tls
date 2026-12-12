#!/bin/bash
# Run from the PalmTLS repository root. Use the Python linked to OpenSSL 3.
set -euo pipefail
: "${M515_SESSION:?Path to a ready m515 session}"
: "${CLOUDPILOT:?Path to the native CloudpilotEmu DragonBall executable}"
: "${BASELINE_PRC:?Path to the full baseline 68K library}"
: "${CANDIDATE_PRC:?Path to the full candidate 68K library}"
: "${OUTPUT_DIR:?Path for a new private run directory}"
server_python=${SERVER_PYTHON:-python3}
group=${TLS13_GROUP:-x25519}
case "$group" in
    x25519|p256) ;;
    *) echo "TLS13_GROUP must be x25519 or p256" >&2; exit 2 ;;
esac
repo=$(pwd)
harness_dir=$(cd "$(dirname "$0")" && pwd)
mkdir "$OUTPUT_DIR"
out=$(cd "$OUTPUT_DIR" && pwd)
fixture="$out/fixture"
bench="$repo/library/bench"
reuse_arg=""
if [[ -n "${REUSE_FIXTURE:-}" ]]; then
    cp -R "$REUSE_FIXTURE" "$fixture"
    rm -f "$fixture/ready" "$fixture/connections.jsonl"
    reuse_arg="--reuse-fixtures"
fi
"$server_python" "$bench/handshake-server.py" --directory "$fixture" --port 23443 \
    --anchors 8 --group "$group" ${reuse_arg:+"$reuse_arg"} > "$out/server.log" 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true' EXIT
for ((i=0; i<300; ++i)); do
    [[ -f "$fixture/ready" ]] && break
    kill -0 "$server_pid"
    sleep 0.1
done
test -f "$fixture/ready"
mkdir "$out/build"
patch -s -o "$out/build/handshake.c" "$bench/handshake.c" "$harness_dir/m515-tls12-timing.patch"
cp "$fixture/handshake_vectors.inc" "$out/build/"
printf '%s\n' '$(BUILD)/handshake.o: $(BUILD)/handshake.c' \
    $'\t$(CC) $(CFLAGS) -c $(BUILD)/handshake.c -o $@' > "$out/build/bench-scratch.mk"
make -C "$bench" -f Makefile -f "$out/build/bench-scratch.mk" BUILD="$out/build" handshake
for name in baseline candidate; do
    case "$name" in
        baseline) lib="$BASELINE_PRC" ;;
        candidate) lib="$CANDIDATE_PRC" ;;
    esac
    "$server_python" "$bench/run-emulator.py" --emulator "$CLOUDPILOT" --session "$M515_SESSION" \
        --output "$out/$name" --dragonball-overclock 1 --handshake --network \
        --handshake-fixture "$fixture" --prc "$out/build/PalmTLSHandshakeBench.prc" --library "$lib"
done
"$server_python" - "$out" "$bench" "$group" <<'PYTHON'
import hashlib
import json
import statistics
import sys
from pathlib import Path
out, bench = map(Path, sys.argv[1:3])
group = sys.argv[3]
# The m515 client offers X25519 first and retries for P-256.
hellos = {'x25519': 1, 'p256': 2}[group]
sys.path.insert(0, str(bench))
from handshake_results import extract, load
for name in ('baseline', 'candidate'):
    run = out / name
    meta = json.loads((run / 'metadata.json').read_text())
    data = extract(run/'databases.zip')
    assert (run / 'results.csv').read_text() == data
    rows, phases = load(data, dragonball=True)
    logs = [json.loads(s) for s in (run/'server-connections.jsonl').read_text().splitlines()]
    assert len(logs) == 18
    for row in logs[:10]:
        assert row['version'] == 'TLSv1.3' and row['group'] == group
        assert row['cipher'] == 'TLS_AES_128_GCM_SHA256' and row['request'] == 'probe\n'
        assert row['client_hellos'] == hellos and not row['resumed']
    assert 'BAD_CERTIFICATE' in logs[10]['error'] and 'UNKNOWN_CA' in logs[11]['error']
    for row in logs[12:]:
        assert row['version'] == 'TLSv1.2' and row['cipher'] == 'ECDHE-ECDSA-AES128-GCM-SHA256'
        assert row['request'] == 'check\n' and row['client_hellos'] == 1 and not row['resumed']
    assert meta['dragonball_overclock']==1
    assert hashlib.sha256((run/'PalmTLSHandshakeBench.prc').read_bytes()).hexdigest()==meta['prc_sha256']
    assert hashlib.sha256((run/'PalmTLS68K.prc').read_bytes()).hexdigest()==meta['library_sha256']
    tls12 = {}
    for line in data.splitlines():
        if line.startswith('# tls12_open,'):
            sample, kind, wall, load_ticks, hs, hz = map(int, line.split(',')[1:])
            assert hz == 100 and abs(load_ticks+hs-wall)<=3 and bool(load_ticks)==(kind==0)
            assert (sample,kind) not in tls12
            tls12[sample,kind] = (load_ticks+hs)*10
    assert set(tls12)=={(i,k) for i in range(3) for k in range(2)}
    for state, kind in [('cold',0), ('warm',1)]:
        timings = [v for (sample,k),v in tls12.items() if k==kind]
        print(name, 'TLS1.2', state, statistics.median(timings), 'ms')
        timings = [(v['load_ticks']+v['handshake_ticks'])*1000/v['frequency']
                   for (case,sample),v in rows.items() if case=='cache_full_'+state]
        print(name, 'TLS1.3', state, statistics.median(timings), 'ms')
        agreement = [phases[case,sample,0,'key_agreement'][0] * 1000 / v['frequency']
                     for (case,sample),v in rows.items() if case=='cache_full_'+state]
        print(name, 'TLS1.3', group, state, 'agreement', statistics.median(agreement), 'ms')
PYTHON
