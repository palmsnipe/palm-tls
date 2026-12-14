#!/usr/bin/env python3
"""Compare PalmTLSArm PRCs with paired TLS 1.3 opens. Keep the work directory private."""
import argparse
import csv
import json
import os
from pathlib import Path
import runpy
from statistics import mean, median
import subprocess
import sys

BENCH = Path(__file__).resolve().parents[2]
RSA = BENCH / 'baselines/2026-12-10-arm-rsa'
sys.path[:0] = [str(BENCH), str(BENCH.parents[1] / 'scripts')]
from release_common import digest, native, require, sha

probe = runpy.run_path(str(RSA / 'reproduce-rsa.py'))
CIPHER = 'TLS_AES_256_GCM_SHA384'
DEVICES = {'e2': 'Tungsten E2', 'tx': 'Palm TX'}
FIXTURES = ('p256', 'mixed')
BUILDS = ('baseline', 'candidate')


def prepare(args, server, env):
    args.output.mkdir(mode=0o700, parents=True)
    subprocess.run(['patch', '-s', '-o', server, BENCH / 'handshake-server.py',
                    RSA / 'rsa-fixture.patch'], check=True)
    Path(env['OPENSSL_CONF']).write_text(
        'openssl_conf = openssl_init\n[openssl_init]\nssl_conf = tls_policy\n'
        '[tls_policy]\nsystem_default = benchmark\n[benchmark]\nCiphersuites = ' + CIPHER + '\n')
    for mode in args.fixtures:
        work = args.output / mode
        work.mkdir()
        fixture = work / 'fixture'
        # Generate the P-256 chain with the original server. The RSA patch
        # changes the first root, leaves the leaf on P-256 and logs signatures.
        generator = server if mode == 'mixed' else BENCH / 'handshake-server.py'
        cmd = [sys.executable, generator, '--directory', fixture, '--group', 'p256',
               '--port', str(args.port), '--anchors', str(args.anchors)]
        with probe['running_server'](cmd, env, work, fixture):
            subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname',
                            'localhost', '-CAfile', fixture / 'root0.pem', fixture / 'server.pem'],
                           check=True)
            app = probe['benchmark_app'](BENCH, work, fixture, args.baseline)
        for build in BUILDS:
            subprocess.run([sys.executable, BENCH / 'bind-release-image.py', app,
                            getattr(args, build), work / f'{build}-bench.prc'], check=True)


def launches(args):
    for rep in range(1, args.repeats + 1):
        for mode in args.fixtures:
            for board in (args.boards if rep % 2 else reversed(args.boards)):
                forward = (rep + (board == 'tx') + (mode == 'mixed')) % 2
                for position, build in enumerate(BUILDS if forward else BUILDS[::-1], 1):
                    yield mode, board, rep, build, position


def measure(args, server, env, mode, board, build, run):
    work = run.parent
    fixture = work / 'fixture'
    cmd = [sys.executable, server, '--directory', fixture, '--group', 'p256',
           '--port', str(args.port), '--reuse-fixtures']
    with probe['running_server'](cmd, env, work, fixture):
        others = subprocess.run(['pgrep', '-x', 'cp-uarm'], capture_output=True)
        require(others.returncode in (0, 1), 'failed to count concurrent emulators')
        count = len(others.stdout.split())
        print('START', mode, run.name, 'other_emulators', count, flush=True)
        subprocess.run([sys.executable, BENCH / 'run-emulator.py', '--release', '--network',
                        '--emulator', args.emulator, '--session', getattr(args, board),
                        '--mips', '100', '--output', run, '--prc', work / f'{build}-bench.prc',
                        '--library', getattr(args, build), '--handshake-fixture', fixture], check=True)
    (run / 'other-emulators.txt').write_text(f'{count}\n')


def save(path, rows):
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)


def compare(samples):
    for mode in (*FIXTURES, 'all'):
        for board in DEVICES:
            for case in ('cold_full', 'warm_full', 'resumed'):
                rows = [r for r in samples if r['board'] == board and r['case'] == case
                        and mode in ('all', r['fixture'])]
                if not rows:
                    continue
                result = dict(fixture=mode, board=board, case=case, n_each=len(rows) // 2)
                for build in BUILDS:
                    times = sorted(10 * int(r['open_ticks']) for r in rows if r['build'] == build)
                    result[build + '_mean_ms'] = mean(times)
                    result[build + '_median_ms'] = median(times)
                    result[build + '_p90_ms'] = times[(9 * len(times) - 1) // 10]
                old, new = result['baseline_mean_ms'], result['candidate_mean_ms']
                result['mean_saved_ms'] = round(old - new, 3)
                result['mean_saved_pct'] = round(100 * (old - new) / old, 2) if old else ''
                yield result


def quiet_pairs(samples):
    # Drop both halves of a pair if either launch saw another emulator.
    def pair(row):
        return row['board'], row['fixture'], row['run']
    busy = {pair(r) for r in samples if r['other_emulators']}
    return [r for r in samples if pair(r) not in busy]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('baseline', 'candidate', 'emulator', 'e2', 'tx', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=4)
    parser.add_argument('--anchors', type=int, default=8)
    parser.add_argument('--port', type=int, default=37443)
    parser.add_argument('--fixture', choices=FIXTURES, help='restrict a separate run to one issuer')
    parser.add_argument('--board', choices=DEVICES, help='restrict a separate run to one emulator')
    parser.add_argument('--check', action='store_true', help='recheck saved runs and rebuild CSVs')
    args = parser.parse_args()
    args.fixtures = (args.fixture,) if args.fixture else FIXTURES
    args.boards = (args.board,) if args.board else tuple(DEVICES)
    if min(args.repeats, args.anchors) < 1:
        parser.error('use positive repeats and anchors')
    args.output = args.output.resolve()
    server = args.output / 'rsa-server.py'
    env = dict(os.environ, PALM_BENCH_RSA_LEAF='0', OPENSSL_CONF=str(args.output / 'openssl.cnf'))
    hashes = {k: digest(getattr(args, k)) for k in ('emulator', *DEVICES, *BUILDS)}
    images = {k: sha(native(getattr(args, k).read_bytes())) for k in BUILDS}
    if not args.check:
        prepare(args, server, env)
    bind = runpy.run_path(str(BENCH / 'bind-release-image.py'))['bind']
    for mode in args.fixtures:
        work = args.output / mode
        for build in BUILDS:
            expected = bind(work / 'build/PalmTLSReleaseBench.prc', getattr(args, build))
            require(expected == (work / f'{build}-bench.prc').read_bytes(),
                    f'wrong benchmark image for {mode} {build}')
    samples = []
    for mode, board, rep, build, position in launches(args):
        work = args.output / mode
        run = work / f'{board}-{build}-{rep}'
        if not args.check:
            measure(args, server, env, mode, board, build, run)
        meta = json.loads((run / 'metadata.json').read_text())
        expected = dict(benchmark_type='tls_release', mips=100, library_sha256=hashes[build],
                        arm_image_sha256=images[build], session_sha256=hashes[board],
                        emulator_sha256=hashes['emulator'], prc_sha256=digest(work / f'{build}-bench.prc'))
        require(all(meta[k] == v for k, v in expected.items()), f'wrong inputs at {run}')
        require('device: ' + DEVICES[board] in (run / 'emulator.log').read_text().splitlines(),
                f'wrong device at {run}')
        fixture = json.loads((run / 'server.json').read_text())
        require(fixture['trust_anchor_count'] == args.anchors and fixture['port'] == args.port
                and fixture['trust_sha256'] == digest(work / 'fixture/trust.pem')
                and fixture['leaf_sha256'] == digest(work / 'fixture/server.der'), f'wrong fixture at {run}')
        count = int((run / 'other-emulators.txt').read_text())
        for row in probe['check'](run, '0403', CIPHER):
            samples.append(dict(fixture=mode, board=board, build=build, run=rep, position=position,
                                other_emulators=count, **row))
        print('PASS', mode, run.name, flush=True)
    summary = list(compare(samples))
    save(args.output / 'samples.csv', samples)
    save(args.output / 'comparison.csv', summary)
    quiet = list(compare(quiet_pairs(samples)))
    if quiet:
        save(args.output / 'quiet-pairs.csv', quiet)
    for row in summary:
        if row['fixture'] == 'all':
            print(row['board'], row['case'], row['baseline_mean_ms'], '->',
                  row['candidate_mean_ms'], 'ms', row['mean_saved_pct'], '% saved')


if __name__ == '__main__':
    os.umask(0o077)
    main()
