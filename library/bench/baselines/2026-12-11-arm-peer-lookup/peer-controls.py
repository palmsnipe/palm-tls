#!/usr/bin/env python3
"""Exercise CA verification, exact-peer matching and rejection on two Palm OS sessions."""
import argparse
import hashlib
import json
import os
import runpy
import shutil
import socketserver
import ssl
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
sys.path.insert(0, str(BENCH))
import release_results

RUNNER = runpy.run_path(str(BENCH / 'run-emulator.py'))
PORT = 26517
CASES = ('ca', 'exact', 'different', 'chain', 'expired', 'retry')
PLAN = [(v, name) for v in (13, 12) for name in CASES] + [(12, 'malformed')]
FAILURES = {'different': -188, 'expired': -151, 'malformed': -140}


def prepare(work, library):
    work.mkdir(parents=True)
    fixture = work / 'fixture'
    meta = runpy.run_path(str(BENCH / 'handshake-server.py'))['fixtures'](fixture, PORT, 2)
    # Reissue the same CSR. The new certificate has the original subject,
    # public key and issuer but is not the exact DER the client trusts.
    for name, end in [('different', '20400101000000Z'), ('expired', '20190101000000Z')]:
        subprocess.run(['openssl', 'ca', '-batch', '-notext', '-config', 'ca.cnf',
                        '-cert', 'root0.pem', '-keyfile', 'root0.key', '-extensions', 'leaf',
                        '-startdate', '20180101000000Z', '-enddate', end, '-in', 'server.csr',
                        '-out', name + '.pem'], cwd=fixture, check=True, capture_output=True)
    (fixture / 'chain.pem').write_bytes((fixture / 'server.pem').read_bytes() +
                                        (fixture / 'root0.pem').read_bytes())
    for name in ('different', 'expired'):
        der = ssl.PEM_cert_to_DER_cert((fixture / (name + '.pem')).read_text())
        meta[name] = hashlib.sha256(der).hexdigest()
        assert meta[name] != meta['leaf_sha256']
    (fixture / 'server.json').write_text(json.dumps(meta) + '\n')
    shutil.copyfile(fixture / 'handshake_vectors.inc', work / 'handshake_vectors.inc')
    subprocess.run(['patch', '-s', '-o', work / 'release.c', BENCH / 'release.c',
                    HERE / 'peer-controls.patch'], cwd=work, check=True)
    arm = work / 'armc0001.bin'
    arm.write_bytes(RUNNER['native_image'](library))
    makefile = (BENCH / 'Makefile').read_text().replace('release.o: release.c ',
                                                        'release.o: $(BUILD)/release.c ')
    subprocess.run(['make', '-C', BENCH, '-o', arm, '-f', '-', 'BUILD=' + str(work),
                    work / 'PalmTLSReleaseBench.prc'], input=makefile, text=True, check=True)


class Server(socketserver.TCPServer):
    allow_reuse_address = True


def malformed(sock, context, leaf):
    # TLS 1.2 sends the Certificate message in cleartext. Replace only the
    # DER SEQUENCE tag. Require rejection before any ClientKeyExchange.
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    engine = context.wrap_bio(incoming, outgoing, server_side=True)
    while True:
        data = sock.recv(8192)
        assert data
        incoming.write(data)
        try:
            engine.do_handshake()
        except ssl.SSLWantReadError:
            if outgoing.pending:
                break
    flight = outgoing.read()
    assert flight.count(leaf) == 1 and leaf[0] == 0x30
    sock.sendall(flight.replace(leaf, b'\x31' + leaf[1:]))
    reply = bytearray()
    while len(reply) < 7:
        try:
            chunk = sock.recv(7 - len(reply))
        except ConnectionResetError:
            if not reply:
                return 'reset'
            raise
        if not chunk:
            break
        reply.extend(chunk)
    if not reply:
        return 'closed'
    assert len(reply) == 7 and reply[:1] == b'\x15' and reply[3:6] == b'\x00\x02\x02', reply
    return reply.hex()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        fixture = self.server.fixture
        version, name = PLAN[len(self.server.rows)]
        row = {'version': version, 'case': name}
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, f'TLSv1_{version - 10}')
        ctx.set_ecdh_curve('prime256v1')
        ctx.set_ciphers('ECDHE-ECDSA-AES128-GCM-SHA256')
        ctx.num_tickets = 0
        pem = name if name in ('different', 'expired', 'chain') else 'server'
        ctx.load_cert_chain(fixture / (pem + '.pem'), fixture / 'server.key')
        self.request.settimeout(15)
        if name == 'malformed':
            row['reply'] = malformed(self.request, ctx, (fixture / 'server.der').read_bytes())
        else:
            try:
                with ctx.wrap_socket(self.request, server_side=True) as conn:
                    assert not conn.session_reused
                    row['request'] = conn.recv(256).decode('ascii')
                    if row['request']:
                        conn.sendall(b'OK\n')
            except ssl.SSLError as exc:
                row['error'] = exc.reason
        self.server.rows.append(row)
        with (fixture / 'connections.jsonl').open('a') as stream:
            stream.write(json.dumps(row) + '\n')


def check_client(text):
    rows = [line.split(',') for line in text.splitlines() if line.startswith('# peer,')]
    assert len(rows) == len(PLAN) and text.endswith('# complete release-v1\n')
    results = []
    for row, (version, case) in zip(rows, PLAN):
        _, name, sample, protocol, err, status, tls_error, reused = row
        assert name == case and int(protocol) == version - 12 and err == reused == '0', row
        assert int(sample) == (CASES.index(name) if name in CASES else 6)
        assert int(status) == (7 if name in FAILURES else 0), row
        assert int(tls_error) == FAILURES.get(name, 0), row
        results.append({'version': version, 'case': case, 'status': int(status),
                        'tls_error': int(tls_error)})
    return results


def run(work, library, label):
    fixture = work / 'fixture'
    report = {}
    for board in ('e2', 'tx'):
        out = work / label / board
        args = SimpleNamespace(output=out, session=Path(os.environ[board.upper() + '_SESSION']),
                               emulator=Path(os.environ['CP_UARM']), library=library,
                               prc=work / 'PalmTLSReleaseBench.prc', mips=100, device='auto',
                               timeout=120, network=True, handshake=True, release=True,
                               handshake_fixture=fixture)
        with Server(('127.0.0.1', PORT), Handler) as server:
            server.fixture, server.rows = fixture, []
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch.object(release_results, 'load', check_client):
                    RUNNER['run'](args)
            finally:
                server.shutdown()
                worker.join()
        raw = release_results.extract(out / 'databases.zip')
        assert raw == (out / 'results.csv').read_text()
        results = check_client(raw)
        logs = [json.loads(line) for line in (out / 'server-connections.jsonl').read_text().splitlines()]
        assert logs == server.rows and len(logs) == len(PLAN)
        for row, entry in zip(results, logs):
            assert (entry['version'], entry['case']) == (row['version'], row['case'])
            if row['case'] == 'malformed':
                assert entry['reply'] in ('reset', 'closed') or entry['reply'].startswith('15'), entry
            elif row['case'] in FAILURES:
                expected = ('TLSV1_ALERT_UNKNOWN_CA' if row['case'] == 'different'
                            else 'SSLV3_ALERT_CERTIFICATE_EXPIRED')
                assert entry.get('error') == expected and 'request' not in entry, entry
            else:
                assert entry['request'] == 'release-probe\n'
        meta = json.loads((out / 'metadata.json').read_text())
        sha = RUNNER['sha256']
        assert sha(library) == meta['library_sha256'] and sha(args.prc) == meta['prc_sha256']
        report[board] = {k: meta[k] for k in ('session_sha256', 'emulator_sha256', 'library_sha256', 'prc_sha256')}
        report[board].update(database_sha256=sha(out / 'databases.zip'),
                             server_log_sha256=sha(out / 'server-connections.jsonl'), results=results)
    (work / (label + '.json')).write_text(json.dumps(report, indent=2) + '\n')


def compare(work):
    fixture = work / 'fixture'
    subprocess.run(['openssl', 'verify', '-CAfile', 'root0.pem', '-verify_hostname', 'localhost',
                    '-attime', '1796950800', 'server.pem', 'different.pem'], cwd=fixture, check=True)
    inputs = json.loads((fixture / 'server.json').read_text())
    evidence = {'fixture': {k: inputs[k] for k in ('leaf_sha256', 'different', 'expired')},
                'runs': []}
    for build in ('baseline', 'candidate'):
        reports = json.loads((work / (build + '.json')).read_text())
        for board in ('e2', 'tx'):
            row = reports[board]
            folder = work / build / board
            results = check_client(release_results.extract(folder / 'databases.zip'))
            expected = evidence.setdefault('results', results)
            original = row.pop('results')
            assert results == original == expected
            logs = (folder / 'server-connections.jsonl').read_text().splitlines()
            row['malformed_reply'] = json.loads(logs[-1])['reply']
            evidence['runs'].append({'build': build, 'board': board, **row})
    (work / 'peer-checks.json').write_text(json.dumps(evidence, indent=2) + '\n')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('library', type=Path)
    parser.add_argument('action', choices=['prepare', 'baseline', 'candidate'])
    options = parser.parse_args()
    if options.action == 'prepare':
        prepare(options.work.resolve(), options.library)
    else:
        run(options.work.resolve(), options.library, options.action)
        if options.action == 'candidate':
            compare(options.work.resolve())
