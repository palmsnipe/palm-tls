#!/usr/bin/env python3
"""Run from the PalmTLS root with an OpenSSL 3 Python, openssl CLI, Palm toolchain, and stock m515 image."""
import argparse
import csv
import hashlib
import json
import runpy
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

p = argparse.ArgumentParser(description=__doc__)
for name in ('emulator','session','baseline','candidate','output'):
    p.add_argument('--'+name, type=Path, required=True)
args = p.parse_args()
repo = Path.cwd()
bench = repo/'library/bench'
out = args.output.resolve()
out.mkdir(parents=True, exist_ok=False)
for file in ('handshake.c','handshake-server.py','handshake_results.py'):
    shutil.copy2(bench/file,out/file)
patch = Path(__file__).with_name('tls13-host-switch.patch').resolve()
subprocess.run(['patch','-s','-p1','-i',str(patch)],cwd=out,check=True)
sys.path[:0] = [str(out), str(bench)]
import handshake_results as hs
runner = runpy.run_path(str(bench/'run-emulator.py'))['run']
fixture = out/'fixture'
port = 29541
with (out/'server.log').open('w') as log,subprocess.Popen(
    [sys.executable,str(out/'handshake-server.py'),'--directory',str(fixture),'--port',str(port),
     '--group','x25519','--anchors','8'],stdout=log,stderr=subprocess.STDOUT) as server:
    try:
        for _ in range(300):
            if (fixture/'ready').exists(): break
            if server.poll() is not None: raise RuntimeError('server failed to start')
            time.sleep(.1)
        else: raise TimeoutError('fixture server startup')
        shutil.copy2(fixture/'handshake_vectors.inc',out)
        (out/'scratch.mk').write_text('$(BUILD)/handshake.o: $(BUILD)/handshake.c\n\t$(CC) $(CFLAGS) -c $(BUILD)/handshake.c -o $@\n')
        subprocess.run(['make','-C',str(bench),'-f','Makefile','-f',str(out/'scratch.mk'),'BUILD='+str(out),'handshake'],check=True)
        samples = []
        for label,lib in [('baseline',args.baseline),('candidate',args.candidate)]:
            dest=out/label
            runner(SimpleNamespace(output=dest, session=args.session, emulator=args.emulator, library=lib,
                prc=out/'PalmTLSHandshakeBench.prc',dragonball_overclock=1, mips=None,device='auto',
                timeout=240,network=True,handshake=True,handshake_fixture=fixture))
            raw=hs.extract(dest/'databases.zip')
            assert raw == (dest/'results.csv').read_text()
            meta=json.loads((dest/'metadata.json').read_text())
            assert meta['dragonball_overclock']==1 and meta['library_sha256']==hashlib.sha256(lib.read_bytes()).hexdigest()
            rows,phases=hs.load(raw,dragonball=True)
            sigs=hs.load_signature(raw,rows,phases)
            sources=hs.load_signature_sources(raw,rows,phases)
            logs=[json.loads(line) for line in (dest/'server-connections.jsonl').read_text().splitlines()]
            assert len(logs)==8 and 'BAD_CERTIFICATE' in logs[-2]['error'] and 'UNKNOWN_CA' in logs[-1]['error']
            for ix in range(6):
                host = 'other.localhost' if ix%2 else 'localhost'
                key = ('switched_host' if ix%2 else 'host_full_cold', ix//2)
                row=rows[key]
                obs=logs[ix]
                assert obs['sni']==host and obs['version']=='TLSv1.3' and obs['cipher']=='TLS_AES_128_GCM_SHA256'
                assert not obs['resumed'] and obs['group']=='x25519' and obs['client_hellos']==1 and obs['request']=='probe\n'
                assert not row['context_reused'] and not row['session_reused'] and not row['ticket_ready']
                assert bool(row['load_ticks']) == (ix%2==0) and row['frequency']==100
                assert phases[key+(0,'trust')][1]>0 and sigs[key+('peer_table',)][1]==2
                assert sources[key+('certificate',)][1]>0 and sources[key+('certificate_verify',)][1]==1
                samples.append(dict(build=label,host=host,sample=ix//2,
                    total_ms=10*(row['load_ticks']+row['handshake_ticks']),load_ms=10*row['load_ticks'],
                    handshake_ms=10*row['handshake_ticks'],trust_ms=10*phases[key+(0,'trust')][0],
                    signature_ms=10*phases[key+(0,'signature')][0],
                    issuer_ms=10*sources[key+('certificate',)][0],live_ms=10*sources[key+('certificate_verify',)][0],
                    peer_tables_ms=10*sigs[key+('peer_table',)][0]))
        with (out/'samples.csv').open('w') as f:
            w=csv.DictWriter(f,fieldnames=samples[0],lineterminator='\n')
            w.writeheader()
            w.writerows(samples)
    finally:
        server.terminate()
        server.wait(10)
