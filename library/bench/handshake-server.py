#!/usr/bin/env python3
"""Local TLS 1.3 benchmark fixtures and independently logged server results."""
import argparse
import hashlib
import json
import socket
import socketserver
import ssl
import subprocess
import threading
import time
from pathlib import Path


def fixtures(directory, port, anchors, rsa_chain=False, issuer_hash='sha256'):
    # Before the root size was selectable, True meant RSA-4096.
    if rsa_chain is True:
        rsa_chain = 4096
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'index').write_text('')
    (directory / 'serial').write_text('1000\n')
    config = directory / 'ca.cnf'
    config.write_text(f'''[ca]
default_ca=issuer
[issuer]
database={directory}/index
serial={directory}/serial
new_certs_dir={directory}
default_md=sha256
policy=policy
unique_subject=no
[policy]
commonName=supplied
[root]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[intermediate]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyAgreement
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
''')
    def run(*args):
        subprocess.run(['openssl', *map(str, args)], check=True, capture_output=True)
    def request(name, subject, rsa_bits=None):
        if rsa_bits:
            run('genpkey', '-algorithm', 'RSA', '-pkeyopt', f'rsa_keygen_bits:{rsa_bits}',
                '-out', directory / f'{name}.key')
        else:
            run('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', directory / f'{name}.key')
        run('req', '-new', '-key', directory / f'{name}.key', '-subj', '/CN=' + subject,
            '-out', directory / f'{name}.csr')
    def sign(name, ca, extension, selfsign=False):
        args=['ca','-batch','-notext','-config',config,'-keyfile',directory/f'{ca}.key',
              '-startdate','20200101000000Z','-enddate','20400101000000Z',
              '-extensions',extension,'-in',directory/f'{name}.csr','-out',directory/f'{name}.pem']
        if extension == 'intermediate': args += ['-md', issuer_hash]
        if selfsign: args += ['-selfsign']
        else: args += ['-cert',directory/f'{ca}.pem']
        run(*args)
    for i in range(anchors + 1):
        request(f'root{i}', f'PalmTLS Benchmark Root {i}', rsa_chain if i == 0 else None)
        sign(f'root{i}', f'root{i}', 'root', True)
    if rsa_chain:
        request('intermediate', 'PalmTLS Benchmark Intermediate', 2048)
        sign('intermediate', 'root0', 'intermediate')
    request('server', 'localhost')
    sign('server', 'intermediate' if rsa_chain else 'root0', 'leaf')
    bundle=b''.join((directory/f'root{i}.pem').read_bytes() for i in range(anchors))
    (directory/'trust.pem').write_bytes(bundle)
    run('x509','-in',directory/'server.pem','-outform','DER','-out',directory/'server.der')
    if rsa_chain:
        # Send the intermediate on the wire. Keep trust roots-only and pin just the leaf.
        with (directory/'server.pem').open('ab') as chain:
            chain.write((directory/'intermediate.pem').read_bytes())
    def array(name, data):
        return f'static const unsigned char {name}[] = {{'+','.join(map(str,data))+'};\n'
    header=f'#define HANDSHAKE_PORT {port}\n#define HANDSHAKE_SLOW_PORT {port + 1}\n#define HANDSHAKE_TLS12_PORT {port + 2}\n'
    header+=array('kHandshakeTrust',bundle)
    header+=array('kHandshakeWrongTrust',(directory/f'root{anchors}.pem').read_bytes())
    header+=array('kHandshakeLeaf',(directory/'server.der').read_bytes())
    (directory/'handshake_vectors.inc').write_text(header)
    return {'rsa_chain':bool(rsa_chain),'rsa_root_bits':rsa_chain or None,
            'issuer_hash':issuer_hash,'trust_anchor_count':anchors,'trust_bytes':len(bundle),
            'trust_sha256':hashlib.sha256(bundle).hexdigest(),
            'leaf_sha256':hashlib.sha256((directory/'server.der').read_bytes()).hexdigest()}


GROUPS = {'p256': ('prime256v1', 23), 'x25519': ('X25519', 29)}


def trace_handshake(connection, direction, _version, content_type, message_type, data):
    if int(content_type) != 22:
        return
    if direction == 'read' and int(message_type) == 1:
        connection.bench_client_hellos = getattr(connection, 'bench_client_hellos', 0) + 1
    if direction != 'write' or not data or data[0] != 2 or len(data) < 39:
        return
    # ServerHello header, legacy version, random, session ID, cipher and compression.
    offset = 42 + data[38]
    end = offset + 2 + int.from_bytes(data[offset:offset + 2], 'big')
    offset += 2
    while offset + 4 <= min(end, len(data)):
        kind = int.from_bytes(data[offset:offset + 2], 'big')
        size = int.from_bytes(data[offset + 2:offset + 4], 'big')
        offset += 4
        if kind == 51 and size >= 4 and offset + size <= len(data):
            group = int.from_bytes(data[offset:offset + 2], 'big')
            connection.bench_group = next((name for name, (_, number) in GROUPS.items()
                                           if number == group), group)
            return
        offset += size


def serve(args):
    directory=args.directory.resolve()
    if args.reuse_fixtures:
        metadata=json.loads((directory/'server.json').read_text())
        root_bits = metadata.get('rsa_root_bits',4096) if metadata.get('rsa_chain') else None
        if root_bits != args.rsa_chain or metadata.get('issuer_hash','sha256') != args.issuer_hash:
            raise ValueError('reused fixture has a different certificate chain mode')
        if hashlib.sha256((directory/'trust.pem').read_bytes()).hexdigest()!=metadata['trust_sha256']:
            raise ValueError('fixture trust hash mismatch')
    else:
        metadata=fixtures(directory,args.port,args.anchors,args.rsa_chain,args.issuer_hash)
    def make_context(version):
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version=context.maximum_version=version
        group = args.group if version == ssl.TLSVersion.TLSv1_3 else 'p256'
        context.set_ecdh_curve(GROUPS[group][0])
        context._msg_callback = trace_handshake
        context.set_ciphers('ECDHE-ECDSA-AES128-GCM-SHA256')
        context.num_tickets=2
        context.load_cert_chain(directory/'server.pem',directory/'server.key')
        return context
    context=make_context(ssl.TLSVersion.TLSv1_3)
    legacy_context=make_context(ssl.TLSVersion.TLSv1_2)
    # Exercise the empty client Certificate response on the full TLS 1.2 handshake.
    legacy_context.verify_mode = ssl.CERT_OPTIONAL
    lock=threading.Lock()
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            row={}
            try:
                self.request.settimeout(180)
                if self.server.slow:
                    # Delay after ClientHello arrives, so context/keygen time
                    # cannot consume the delay before the client starts I/O.
                    self.request.recv(1,socket.MSG_PEEK)
                    time.sleep(0.15)
                with self.server.context.wrap_socket(self.request,server_side=True) as connection:
                    row.update(version=connection.version(),resumed=connection.session_reused,
                               cipher=connection.cipher()[0],
                               group=getattr(connection, 'bench_group', None),
                               client_hellos=getattr(connection, 'bench_client_hellos', 0))
                    request=connection.recv(256)
                    row['request']=request.decode('ascii',errors='replace')
                    if request: connection.sendall(b'OK\n')
            except (OSError,ssl.SSLError) as error: row['error']=str(error)
            with lock:
                with (directory/'connections.jsonl').open('a') as output:
                    output.write(json.dumps(row)+'\n')
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address=True
        daemon_threads=True
    with Server(('127.0.0.1',args.port),Handler) as server, \
            Server(('127.0.0.1',args.port+1),Handler) as slow, \
            Server(('127.0.0.1',args.port+2),Handler) as legacy:
        server.slow=False
        slow.slow=True
        legacy.slow=False
        server.context=slow.context=context
        legacy.context=legacy_context
        threading.Thread(target=slow.serve_forever,daemon=True).start()
        threading.Thread(target=legacy.serve_forever,daemon=True).start()
        metadata.update(port=server.server_address[1],openssl=ssl.OPENSSL_VERSION,
                        tls13_group=args.group)
        (directory/'server.json').write_text(json.dumps(metadata,indent=2)+'\n')
        (directory/'ready').write_text('ready\n')
        print(json.dumps(metadata),flush=True)
        server.serve_forever()

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,required=True)
    p.add_argument('--port',type=int,default=18443)
    p.add_argument('--anchors',type=int,default=8)
    p.add_argument('--issuer-hash',choices=('sha256','sha384'),default='sha256',
                   help='hash for the signature on the RSA intermediate')
    p.add_argument('--rsa-chain',nargs='?',type=int,choices=(2048,3072,4096),const=4096,
                   help='RSA root bits (default 4096) with an RSA-2048 intermediate and P-256 server')
    p.add_argument('--group',choices=GROUPS,default='p256')
    p.add_argument('--reuse-fixtures',action='store_true')
    if not ssl.HAS_TLSv1_3:
        p.error('requires a Python build with TLS 1.3 support (OpenSSL 1.1.1+)')
    args=p.parse_args()
    if not args.rsa_chain and args.issuer_hash!='sha256':
        p.error('--issuer-hash sha384 requires --rsa-chain')
    serve(args)
