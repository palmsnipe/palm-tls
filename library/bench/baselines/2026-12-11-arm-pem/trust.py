#!/usr/bin/env python3
"""Profile PalmTLS trust setup against one local P-256 fixture."""
import argparse
import csv
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

BENCH = Path('library/bench').resolve()
sys.path[:0] = [str(BENCH), 'scripts']
import handshake_results as hr
from release_common import native, resources

PORT = 28341
ANCHORS = 32
CIPHER = 'TLS_AES_128_GCM_SHA256'
SERVER = BENCH / 'handshake-server.py'
APP = 'PalmTLSHandshakeBench.prc'
ORDERS = {'baseline': ['e2', 'tx', 'tx', 'e2'], 'candidate': ['tx', 'e2', 'e2', 'tx']}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(work, lib):
    work.mkdir(parents=True)
    fixture = work / 'fixture'
    info = runpy.run_path(str(SERVER))['fixtures'](fixture, PORT, ANCHORS)
    (fixture / 'server.json').write_text(json.dumps(info) + '\n')
    shutil.copyfile(fixture / 'handshake_vectors.inc', work / 'handshake_vectors.inc')
    arm = work / 'armc0001.bin'
    arm.write_bytes(native(lib.read_bytes()))
    subprocess.run(['make', '-C', BENCH, 'BUILD=' + str(work), '-o', arm, work / APP], check=True)
    subprocess.run(['node', BENCH / 'validate-armlet.mjs', work / APP, arm], check=True)
    (work / 'openssl.cnf').write_text('''openssl_conf = init
[init]
ssl_conf = tls
[tls]
system_default = benchmark
[benchmark]
Ciphersuites = ''' + CIPHER + '\n')


def launch(work, lib, build):
    runner = runpy.run_path(str(BENCH / 'run-emulator.py'))['run']
    fixture = work / 'fixture'
    bind = runpy.run_path(str(BENCH / 'bind-release-image.py'))['bind']
    app = work / build / APP
    app.parent.mkdir()
    app.write_bytes(bind(work / APP, lib))
    assert native(app.read_bytes()) == native(lib.read_bytes())
    ready = fixture / 'ready'
    ready.unlink(missing_ok=True)
    with (work / (build + '-server.log')).open('w') as log:
        proc = subprocess.Popen([sys.executable, SERVER, '--directory', fixture,
                                 '--port', str(PORT), '--anchors', str(ANCHORS),
                                 '--group', 'p256', '--reuse-fixtures'],
                                env=dict(os.environ, OPENSSL_CONF=str(work / 'openssl.cnf')),
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                if ready.exists():
                    break
                assert proc.poll() is None, 'check server log'
                time.sleep(0.1)
            else:
                raise TimeoutError('server startup')
            for n, board in enumerate(ORDERS[build]):
                folder = work / build / f'{board}-{n//2+1}'
                assert subprocess.run(['pgrep', '-x', 'cp-uarm'], check=False).returncode == 1
                runner(SimpleNamespace(output=folder, prc=app, library=lib, handshake=True,
                                       emulator=Path(os.environ['CP_UARM']), mips=100, device='auto',
                                       session=Path(os.environ[board.upper() + '_SESSION']),
                                       timeout=240, network=True, handshake_fixture=fixture))
                assert hr.validate_server(folder / 'server-connections.jsonl', group='p256') == CIPHER
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def verify_run(folder, report):
    meta = json.loads((folder / 'metadata.json').read_text())
    app, lib = folder / APP, folder / 'PalmTLSArm.prc'
    name = folder.parent.name
    assert digest(app) == meta['prc_sha256'] == report['prc_sha256'][name]
    assert digest(lib) == meta['library_sha256'] == report['libraries'][name]
    assert native(app.read_bytes()) == native(lib.read_bytes())
    assert meta['arm_image_sha256'] == report['arm_image_sha256'][name]
    assert meta['session_sha256'] == report['sessions_sha256'][folder.name.split('-')[0]]
    assert meta['emulator_sha256'] == report['emulator_sha256'] and meta['mips'] == 100
    assert json.loads((folder / 'server.json').read_text()) == report['fixture']
    raw = hr.extract(folder / 'databases.zip')
    assert raw == (folder / 'results.csv').read_text()
    samples, profile = hr.load(raw)
    detail = hr.load_startup(raw, samples, profile)['trust']
    log = folder / 'server-connections.jsonl'
    assert hr.validate_server(log, group='p256') == CIPHER
    conns = [e for e in map(json.loads, log.read_text().splitlines()) if e.get('request') == 'probe\n']
    assert len(samples) == len(conns) == 30
    for ((case, n), row), conn in zip(samples.items(), conns):
        assert row['frequency'] == 100 and conn['resumed'] == bool(row['session_reused'])
        cold = case.endswith('_full_cold')
        parsed = not cold and not row['context_reused']
        ticks, calls = profile[case, n, 0, 'trust']
        assert calls == 1 - row['context_reused']
        values = {'case': case, 'sample': n, 'load_ticks': row['load_ticks'],
                  'handshake_ticks': row['handshake_ticks'], 'trust_ticks': ticks, 'trust_calls': calls}
        for phase in hr.TRUST_PHASES:
            duration, count = detail[case, n, phase]
            if phase in ('pem', 'decode', 'store'):
                assert count == (ANCHORS if cold else 0)
            elif phase == 'cache':
                assert count == int(parsed)
            else:
                assert count == calls
            values[phase + '_ticks'] = duration
            values[phase + '_calls'] = count
        yield values


def check(work, builds=ORDERS):
    fixture = work / 'fixture'
    info = json.loads((fixture / 'server.json').read_text())
    anchors = [(fixture / f'root{i}.pem').read_bytes() for i in range(ANCHORS)]
    assert len(set(anchors)) == info['trust_anchor_count'] == ANCHORS
    bundle = (fixture / 'trust.pem').read_bytes()
    assert b''.join(anchors) == bundle and len(bundle) == info['trust_bytes']
    assert digest(fixture / 'trust.pem') == info['trust_sha256']
    assert digest(fixture / 'server.der') == info['leaf_sha256']
    app = work / APP
    assert bundle in resources(app.read_bytes())[b'code', 1]
    report = {'mips': 100, 'frequency': 100, 'cipher': CIPHER, 'fixture': info,
              'regressions': sorted(hr.REGRESSIONS), 'prc_sha256': {}, 'arm_image_sha256': {},
              'code_sha256': hashlib.sha256(resources(app.read_bytes())[b'code', 1]).hexdigest(),
              'emulator_sha256': digest(Path(os.environ['CP_UARM'])),
              'sessions_sha256': {b: digest(Path(os.environ[b.upper() + '_SESSION'])) for b in ('e2', 'tx')},
              'libraries': {}, 'runs': []}
    rows = []
    for build in builds:
        base = work / build / 'e2-1'
        lib = base / 'PalmTLSArm.prc'
        bind = runpy.run_path(str(BENCH / 'bind-release-image.py'))['bind']
        assert bind(app, lib) == (base / APP).read_bytes()
        report['libraries'][build] = digest(lib)
        report['prc_sha256'][build] = digest(base / APP)
        report['arm_image_sha256'][build] = hashlib.sha256(native(lib.read_bytes())).hexdigest()
        for i, board in enumerate(ORDERS[build]):
            run = i // 2 + 1
            folder = work / build / f'{board}-{run}'
            tag = {'board': board, 'build': build, 'run': run}
            samples = list(verify_run(folder, report))
            assert sum(row['case'].endswith('full_cold') for row in samples) == 10
            rows.extend({**tag, **row} for row in samples)
            report['runs'].append({**tag, 'database_zip_sha256': digest(folder / 'databases.zip'),
                                   'server_log_sha256': digest(folder / 'server-connections.jsonl'),
                                   'results_sha256': digest(folder / 'results.csv')})
    path = work / 'trust-profile.csv'
    with path.open('w') as stream:
        writer = csv.DictWriter(stream, list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    report['trust_profile_csv_sha256'] = digest(path)
    (work / 'trust-checks.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('action', choices=('prepare', 'baseline', 'candidate', 'check'))
    parser.add_argument('library', type=Path, nargs='?')
    args = parser.parse_args()
    workdir = args.work.resolve()
    if args.action != 'check' and not args.library:
        parser.error('provide a Full ARM PRC path for this action')
    if args.action == 'prepare':
        prepare(workdir, args.library)
    elif args.action == 'check':
        check(workdir)
    else:
        launch(workdir, args.library, args.action)
