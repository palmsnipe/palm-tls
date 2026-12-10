#!/usr/bin/env python3
"""Run from the repository root with two full PalmTLSArm PRCs and initialized E2 and TX sessions."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
from statistics import mean, median
import subprocess
import sys
import time


def check(run, expected_scheme, cipher):
    import release_results

    contents = release_results.extract(run / 'databases.zip')
    rows = release_results.load(contents)
    log = run / 'server-connections.jsonl'
    if release_results.validate_server(log) != cipher:
        raise ValueError('unexpected cipher')
    connections = [json.loads(line) for line in log.read_text().splitlines()]
    for index, (row, connection) in enumerate(zip(rows, connections)):
        resumed = index % 3 == 2
        expected = dict(version='TLSv1.3', cipher=cipher, group='p256', client_hellos=1,
                        request='release-probe\n', resumed=resumed,
                        signature_scheme=None if resumed else expected_scheme)
        if connection != expected or row['case'] != ('cold_full', 'warm_full', 'resumed')[index % 3]:
            raise ValueError('unexpected handshake or resumption sequence')
        if int(row['sample']) != index // 3 or int(row['frequency']) != 100:
            raise ValueError('unexpected sample index or guest clock')
    return rows


def benchmark_app(bench, work, fixture, library):
    from release_common import native

    build = work / 'build'
    build.mkdir()
    shutil.copyfile(fixture / 'handshake_vectors.inc', build / 'handshake_vectors.inc')
    (build / 'armc0001.bin').write_bytes(native(library.read_bytes()))
    target = build / 'PalmTLSReleaseBench.prc'
    subprocess.run(['make', '-C', bench, 'BUILD=' + str(build),
                    '-o', build / 'armc0001.bin', target], check=True)
    return target


@contextmanager
def running_server(cmd, env, work, fixture):
    for stale in ('connections.jsonl', 'ready'):
        (fixture / stale).unlink(missing_ok=True)
    with (work / 'server.log').open('a') as log, subprocess.Popen(
            cmd, env=env, stdout=log, stderr=subprocess.STDOUT) as process:
        try:
            for _ in range(300):
                if (fixture / 'ready').exists():
                    break
                if process.poll() is not None:
                    raise RuntimeError('local server failed, see server.log')
                time.sleep(0.1)
            else:
                raise TimeoutError('local server did not start')
            yield
        finally:
            process.terminate()
            process.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('baseline', 'candidate', 'emulator', 'e2', 'tx', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    args = parser.parse_args()
    bench = Path.cwd() / 'library/bench'
    sys.path[:0] = [str(bench), str(Path.cwd() / 'scripts')]
    root = args.output.resolve()
    root.mkdir(mode=0o700, parents=True)
    server = root / 'rsa-server.py'
    patch = Path(__file__).with_name('rsa-fixture.patch')
    subprocess.run(['patch', '-s', '-o', server, bench / 'handshake-server.py', patch], check=True)
    cipher = 'TLS_AES_256_GCM_SHA384'
    conf = root / 'openssl.cnf'
    conf.write_text('openssl_conf = openssl_init\n[openssl_init]\nssl_conf = tls_policy\n'
                    '[tls_policy]\nsystem_default = benchmark\n[benchmark]\nCiphersuites = ' + cipher + '\n')
    for mode, repeats, scheme in [('mixed', 3, '0403'), ('rsa', 1, '0804')]:
        work = root / mode
        work.mkdir()
        fixture = work / 'fixture'
        env = dict(os.environ, PALM_BENCH_RSA_LEAF=str(int(mode == 'rsa')), OPENSSL_CONF=str(conf))
        cmd = [sys.executable, server, '--group', 'p256', '--directory', fixture,
               '--port', '19443', '--anchors', '8']
        with running_server(cmd, env, work, fixture):
            subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname', 'localhost',
                            '-CAfile', fixture / 'root0.pem', fixture / 'server.pem'], check=True)
            app = benchmark_app(bench, work, fixture, args.baseline)
        for build, library in [('baseline', args.baseline), ('candidate', args.candidate)]:
            bound = work / (build + '-bench.prc')
            subprocess.run([sys.executable, bench / 'bind-release-image.py', app, library, bound], check=True)
            samples = {}
            for rep in range(1, repeats + 1):
                for board in (('e2', 'tx') if rep % 2 else ('tx', 'e2')):
                    run = work / f'{board}-{build}-{rep}'
                    with running_server(cmd + ['--reuse-fixtures'], env, work, fixture):
                        subprocess.run([sys.executable, bench / 'run-emulator.py', '--release', '--network',
                                        '--emulator', args.emulator, '--session', getattr(args, board),
                                        '--mips', '100', '--output', run, '--prc', bound,
                                        '--library', library, '--handshake-fixture', fixture], check=True)
                    for row in check(run, scheme, cipher):
                        samples.setdefault((board, row['case']), []).append(10 * int(row['open_ticks']))
            for (board, case), times in samples.items():
                print(mode, build, board, case, len(times), f'mean {mean(times):.2f} ms, median {median(times)} ms')


if __name__ == '__main__':
    main()
