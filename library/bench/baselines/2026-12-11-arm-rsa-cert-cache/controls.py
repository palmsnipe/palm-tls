#!/usr/bin/env python3
"""From the repository root, use Python with TLS 1.3 support and the Palm toolchain.
  python3 -B controls.py prepare PRC
  python3 -B controls.py run LABEL PRC
  python3 -B controls.py check LABEL
Set CP_UARM, E2_SESSION and TX_SESSION for run. Port 26477 is used on loopback.
CONTROLS_DIR selects a fresh private work directory. Only controls.json is public.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
from types import SimpleNamespace
from unittest.mock import patch

os.umask(0o077)
bench = Path.cwd() / 'library/bench'
here = Path(__file__).resolve().parent
out = Path(os.environ.get('CONTROLS_DIR', bench.parent / 'build/bench/arm-rsa-controls')).resolve()
build, fixture = out / 'build', out / 'fixture'
app = build / 'PalmTLSReleaseBench.prc'
port = 26477
sys.path.insert(0, str(bench))
import release_results
runner = runpy.run_path(str(bench / 'run-emulator.py'))
sha = runner['sha256']


def prepare(library):
    out.mkdir(parents=True)
    build.mkdir()
    for original, change, dest in (
        ('handshake-server.py', bench / 'baselines/2026-12-10-arm-rsa/rsa-fixture.patch', 'issuer.py'),
        ('release.c', here / 'warm-controls.patch', 'release.c'),
    ):
        subprocess.run(['patch', '-s', '-o', build / dest, bench / original, change], cwd=build, check=True)
    os.environ['PALM_BENCH_RSA_LEAF'] = '0'
    meta = runpy.run_path(str(build / 'issuer.py'))['fixtures'](fixture, port, 8)
    der = bytearray((fixture / 'server.der').read_bytes())
    assert der == ssl.PEM_cert_to_DER_cert((fixture / 'server.pem').read_text())
    der[-1] ^= 1
    (fixture / 'bad.pem').write_text(ssl.DER_cert_to_PEM_cert(bytes(der)))
    meta.update(port=port, bad_leaf_sha256=hashlib.sha256(der).hexdigest(), openssl=ssl.OPENSSL_VERSION)
    (fixture / 'server.json').write_text(json.dumps(meta, indent=2) + '\n')
    verify = ['openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname', 'localhost', '-CAfile', 'trust.pem']
    subprocess.run(verify + ['server.pem'], cwd=fixture, check=True)
    bad = subprocess.run(verify + ['bad.pem'], cwd=fixture, text=True, capture_output=True)
    assert bad.returncode and 'certificate signature failure' in (bad.stdout + bad.stderr).lower()
    shutil.copyfile(fixture / 'handshake_vectors.inc', build / 'handshake_vectors.inc')
    arm = build / 'armc0001.bin'
    arm.write_bytes(runner['native_image'](library))
    # Build the patched client in isolation, including the inert ARM resource.
    make = (bench / 'Makefile').read_text().replace('release.o: release.c ', 'release.o: $(BUILD)/release.c ')
    subprocess.run(['make', '-C', bench, '-o', arm, '-f', '-', 'BUILD=' + str(build), app],
                   text=True, input=make, check=True)
    assert meta['trust_sha256'] == sha(fixture / 'trust.pem')
    assert (fixture / 'trust.pem').read_bytes() in app.read_bytes()
    assert runner['native_image'](app) == arm.read_bytes()
    with_server(host_control, host=True)
    print('Prepared', app, sha(app))


class Server(socketserver.TCPServer):
    allow_reuse_address = True


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        row = {}
        pem = fixture / ('bad.pem' if len(self.server.rows) == 2 else 'server.pem')

        def trace(conn, direction, version, content, kind, data):
            if direction == 'read' and int(content) == 21:
                row['alert'] = data.hex()
            if int(content) != 22:
                return
            if direction == 'read' and int(kind) == 1:
                row['hellos'] = row.get('hellos', 0) + 1
            if direction == 'write' and int(kind) == 11:
                # TLS 1.3 Certificate header, request context and certificate list length.
                pos = 5 + data[4] + 3
                size = int.from_bytes(data[pos:pos + 3], 'big')
                row['leaf_sha256'] = hashlib.sha256(data[pos + 3:pos + 3 + size]).hexdigest()
            if direction == 'write' and int(kind) == 15:
                row['signature_scheme'] = data[4:6].hex()

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_ecdh_curve('prime256v1')
        ctx.load_cert_chain(pem, fixture / 'server.key')
        ctx.num_tickets = 0
        ctx.sni_callback = lambda _, host, __: row.update(hostname=host)
        ctx._msg_callback = trace
        self.request.settimeout(15)
        try:
            with ctx.wrap_socket(self.request, server_side=True) as tls:
                row.update(cipher=tls.cipher()[0], resumed=tls.session_reused)
                row['request'] = tls.recv(256).decode('ascii')
                if row['request']:
                    tls.sendall(b'OK\n')
        except ssl.SSLError as exc:
            row['error'] = exc.reason
        self.server.rows.append(row)
        with (fixture / 'connections.jsonl').open('a') as log:
            log.write(json.dumps(row) + '\n')


def host_control():
    for i in range(4):
        ctx = ssl.create_default_context(cafile=fixture / 'trust.pem')
        ctx.set_ecdh_curve('prime256v1')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=5) as raw, \
                    ctx.wrap_socket(raw, server_hostname='localhost') as tls:
                assert i != 2
                tls.sendall(b'release-probe\n')
                assert tls.recv(3) == b'OK\n'
        except ssl.SSLCertVerificationError as exc:
            assert i == 2 and exc.verify_code == 7, exc


def check_server(rows, meta, host=False):
    assert len(rows) == 4
    for i, row in enumerate(rows):
        assert row['hellos'] == 1 and row['hostname'] == 'localhost' and row['signature_scheme'] == '0403', row
        assert row['leaf_sha256'] == meta['bad_leaf_sha256' if i == 2 else 'leaf_sha256']
        if i == 2:
            assert 'error' in row and 'request' not in row
            if not host:
                assert row['alert'] == '022a' and row['error'] == 'SSLV3_ALERT_BAD_CERTIFICATE', row
        else:
            assert not row['resumed'] and row['request'] == 'release-probe\n' and 'error' not in row


def with_server(client, host=False):
    with Server(('127.0.0.1', port), Handler) as server:
        server.rows = []
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            client()
        finally:
            server.shutdown()
            worker.join()
    check_server(server.rows, json.loads((fixture / 'server.json').read_text()), host)


def check_client(text):
    rows = text.splitlines()
    assert len(rows) == 9 and rows[-1] == '# complete release-v1', rows
    assert rows[5] == '# flipped,0,7,-155,0,0', rows[5]
    checks = []
    for i, pos, name in ((0, 1, 'cold'), (1, 3, 'warm'), (3, 6, 'retry')):
        row, profile = rows[pos].split(','), rows[pos + 1].split(',')
        assert row[:3] == [name, str(i), '100'] and row[6] == '0'
        assert bool(int(row[4])) == (i == 0) and profile[:2] == ['# profile', str(i)]
        reuse, issuer, issuer_ticks, live, live_ticks = map(int, profile[2:])
        assert reuse == (i == 1) and issuer == live == 1, profile
        checks.append(dict(case=name, context_reused=bool(reuse), session_reused=False,
                           issuer_ticks=issuer_ticks, certificate_verify_ticks=live_ticks))
    checks.insert(2, dict(case='flipped', status=7, tls_error=-155, session_reused=False, load_ticks=0))
    return checks


def check(label):
    reports = {}
    for board in ('e2', 'tx'):
        path = out / label / board
        meta = json.loads((path / 'metadata.json').read_text())
        assert sha(path / 'session.img') == meta['session_sha256']
        assert meta['mips'] == 100 and sha(path / 'PalmTLSArm.prc') == meta['library_sha256']
        assert sha(path / 'PalmTLSHandshakeBench.prc') == meta['prc_sha256'] == sha(app)
        text = release_results.extract(path / 'databases.zip')
        assert text == (path / 'results.csv').read_text()
        rows = [json.loads(line) for line in (path / 'server-connections.jsonl').read_text().splitlines()]
        server = json.loads((path / 'server.json').read_text())
        assert server == json.loads((fixture / 'server.json').read_text())
        check_server(rows, server)
        reports[board] = {k: meta[k] for k in ('session_sha256', 'emulator_sha256', 'library_sha256', 'prc_sha256', 'mips')}
        reports[board].update(fixture=server, opens=check_client(text), connections=rows)
    assert reports['e2']['library_sha256'] == reports['tx']['library_sha256']
    (out / label / 'controls.json').write_text(json.dumps(reports, indent=2) + '\n')
    print('Checked warm RSA certificate rejection and valid retry on both boards.')


def run(label, library):
    (out / label).mkdir()
    for board in ('e2', 'tx'):
        args = SimpleNamespace(output=out / label / board, session=Path(os.environ[board.upper() + '_SESSION']),
                               emulator=Path(os.environ['CP_UARM']), library=library, prc=app, mips=100,
                               device='auto', timeout=120, network=True, handshake=True, release=True,
                               handshake_fixture=fixture)
        # The controls replace the standard release workload's 15 timing samples.
        with patch.object(release_results, 'load', check_client):
            with_server(lambda: runner['run'](args))
    check(label)


if __name__ == '__main__':
    if sys.argv[1:2] == ['prepare'] and len(sys.argv) == 3:
        prepare(Path(sys.argv[2]))
    elif len(sys.argv) in (3, 4) and re.fullmatch(r'[a-zA-Z0-9_-]+', sys.argv[2]):
        if sys.argv[1] == 'run' and len(sys.argv) == 4:
            run(sys.argv[2], Path(sys.argv[3]))
        elif sys.argv[1] == 'check' and len(sys.argv) == 3:
            check(sys.argv[2])
        else:
            sys.exit(__doc__)
    else:
        sys.exit(__doc__)
