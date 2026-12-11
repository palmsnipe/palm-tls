#!/usr/bin/env python3
"""From repository root, run 'python3 -B controls.py prepare' then '... run LABEL PRC'.
Set M515_SESSION, CLOUDPILOT, and optionally REUSE_FIXTURE and CONTROLS_DIR.
The controls use ports 25443-25445. Keep the output private, including test keys.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import ssl
import subprocess
import sys
import time

os.umask(0o077)
bench = Path.cwd() / 'library/bench'
here = Path(__file__).resolve().parent
out = Path(os.environ.get('CONTROLS_DIR', bench.parent / 'build/bench/tls12-controls')).resolve()
build, fixture = out / 'build', out / 'fixture'
port = 25443
timing = bench / 'baselines/2026-12-09-dragonball-private-p256/m515-tls12-timing.patch'
app = build / 'PalmTLSHandshakeBench.prc'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare():
    build.mkdir(parents=True)
    fixture.mkdir()
    if 'REUSE_FIXTURE' in os.environ:
        src = Path(os.environ['REUSE_FIXTURE'])
        for name in ('handshake_vectors.inc', 'server.der', 'server.key', 'server.pem', 'trust.pem'):
            shutil.copyfile(src / name, fixture / name)
        meta = json.loads((src / 'server.json').read_text())
    else:
        meta = runpy.run_path(str(bench / 'handshake-server.py'))['fixtures'](fixture, port, 8)
    assert meta['trust_anchor_count'] == 8 and meta['trust_sha256'] == sha(fixture/'trust.pem')
    assert meta['leaf_sha256'] == sha(fixture/'server.der')
    header = (fixture/'handshake_vectors.inc').read_text().splitlines(keepends=True)
    for i, name in enumerate(('PORT', 'SLOW_PORT', 'TLS12_PORT')):
        assert header[i].startswith('#define HANDSHAKE_' + name + ' ')
        header[i] = f'#define HANDSHAKE_{name} {port+i}\n'
    (build/'handshake_vectors.inc').write_text(''.join(header))
    der = bytearray((fixture/'server.der').read_bytes())
    assert der == ssl.PEM_cert_to_DER_cert((fixture/'server.pem').read_text())
    der[-1] ^= 1
    (fixture/'bad.pem').write_text(ssl.DER_cert_to_PEM_cert(bytes(der)))
    meta.update(port=port, bad_leaf_sha256=hashlib.sha256(der).hexdigest())
    (fixture/'server.json').write_text(json.dumps(meta, indent=2)+'\n')
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(fixture/'bad.pem', fixture/'server.key')
    verify = ['openssl', 'verify', '-CAfile', 'trust.pem']
    subprocess.run(verify + ['server.pem'], cwd=fixture, check=True)
    bad = subprocess.run(verify + ['bad.pem'], cwd=fixture, capture_output=True, text=True)
    assert bad.returncode and 'certificate signature failure' in (bad.stdout + bad.stderr).lower(), bad
    for original, patch, dest in ((bench/'handshake.c', timing, 'timed.c'),
                                  (build/'timed.c', here/'warm-controls.patch', 'handshake.c'),
                                  (bench/'handshake-server.py', here/'bad-signature.patch', 'server.py')):
        subprocess.run(['patch', '-s', '-o', build/dest, original, patch], cwd=build, check=True)
    # Use the existing inert ARM resource required by the benchmark Makefile.
    # Mark this target old so make cannot rebuild anything in library/build/palm.
    arm = build/'armc0001.bin'
    shutil.copyfile(bench.parent/'build/palm/armc0001.bin', arm)
    subprocess.run(['make', '-C', bench, '-o', arm, '-f', 'Makefile', '-f', '-',
                    'BUILD='+str(build), 'handshake'], check=True, text=True, input=
                   '$(BUILD)/handshake.o: $(BUILD)/handshake.c\n\t$(CC) $(CFLAGS) -c $(BUILD)/handshake.c -o $@\n')
    assert (fixture/'trust.pem').read_bytes() in app.read_bytes()
    print('Prepared', app, sha(app))


def check(run):
    meta = json.loads((run/'metadata.json').read_text())
    assert meta['dragonball_overclock'] == 1 and sha(run/app.name) == meta['prc_sha256'] == sha(app)
    assert sha(run/'PalmTLS68K.prc') == meta['library_sha256']
    rows = [json.loads(line) for line in (run/'server-connections.jsonl').read_text().splitlines()]
    assert len(rows) == 26 and [i for i,r in enumerate(rows) if r['bad_signature']] == [14]
    errors = {10:'BAD_CERTIFICATE', 11:'UNKNOWN_CA', 14:'BAD_CERTIFICATE', 17:'BAD_CERTIFICATE', 20:'UNKNOWN_CA'}
    for i, r in enumerate(rows):
        if i in errors:
            assert errors[i] in r['error'] and 'request' not in r, (i, r)
            continue
        assert not r['resumed'] and r['client_hellos'] == 1 and 'error' not in r, (i,r)
        if i < 10:
            assert (r['version'],r['cipher'],r['group'],r['request']) == ('TLSv1.3','TLS_AES_128_GCM_SHA256','x25519','probe\n')
        else:
            assert (r['version'],r['cipher'],r['request']) == ('TLSv1.2','ECDHE-ECDSA-AES128-GCM-SHA256','check\n')
    sys.path.insert(0, str(bench))
    from handshake_results import extract
    data = extract(run/'databases.zip')
    assert data == (run/'results.csv').read_text()
    lines = data.splitlines()
    def records(name):
        return [list(map(int,l.split(',')[1:])) for l in lines if l.startswith('# tls12_'+name+',')]
    rejected = records('reject')
    assert rejected == [[0,7,-155,0,0],[1,7,-322,0,0],[2,7,-188,0,0]], rejected
    opens = records('open')
    assert [r[:2] for r in opens] == [[i,k] for i in range(4) for k in range(5 if i==3 else 2)]
    for i,k,wall,load,hs,hz in opens:
        assert hz == 100 and abs(wall-load-hs) <= 3 and bool(load) == (i<3 and k==0) and hs>0
    names = ('after_rejection','repeat','no_context_reuse','after_bypass','repeat_again')
    report = {k:meta[k] for k in ('session_sha256','emulator_sha256','library_sha256','prc_sha256','dragonball_overclock')}
    report.update(tls12_reject_columns='case,status,tls_error,load_ticks,session_reused',
                  fixture=json.loads((run/'server.json').read_text()), tls12_rejections=rejected,
                  tls12_open_columns='group,index,wall_ticks,load_ticks,handshake_ticks,ticks_per_second',
                  tls12_open=opens, control_handshake_ms=dict(zip(names, [r[4]*10 for r in opens[-5:]])))
    (run/'controls.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Three warmed TLS 1.2 rejections and 11 full TLS 1.2 handshakes checked.', report['control_handshake_ms'])


def run(label, library):
    if label in ('build', 'fixture'):
        raise ValueError('Reserved run label')
    target = out / label
    target.mkdir()
    live = target/'fixture'
    shutil.copytree(fixture, live)
    with (target/'server.log').open('w') as log, subprocess.Popen(
            [sys.executable,'-B',build/'server.py','--directory',live,'--port',str(port),
             '--group','x25519','--reuse-fixtures'],stdout=log,stderr=subprocess.STDOUT) as server:
        try:
            for _ in range(100):
                if (live/'ready').exists(): break
                if server.poll() is not None: raise RuntimeError('See server.log')
                time.sleep(.1)
            else: raise TimeoutError('Server startup')
            subprocess.run([sys.executable,'-B',bench/'run-emulator.py','--network','--handshake',
                            '--emulator',os.environ['CLOUDPILOT'],'--session',os.environ['M515_SESSION'],
                            '--output',target/'run','--dragonball-overclock','1','--handshake-fixture',live,
                            '--prc',app,'--library',library,'--timeout','900'],check=True)
        finally:
            server.terminate()
    check(target/'run')


if __name__ == '__main__':
    if sys.argv[1:] == ['prepare']:
        prepare()
    elif len(sys.argv) in (3,4) and re.fullmatch(r'[a-zA-Z0-9_-]+',sys.argv[2]):
        if sys.argv[1]=='run' and len(sys.argv)==4: run(*sys.argv[2:])
        elif sys.argv[1]=='check' and len(sys.argv)==3: check(out/sys.argv[2]/'run')
        else: sys.exit(__doc__)
    else: sys.exit(__doc__)
