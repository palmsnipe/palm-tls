#!/usr/bin/env python3
"""Build and run checked fresh/resumed TLS 1.3 comparisons against localhost."""
import argparse
import hashlib
import json
import runpy
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace


def main():
    root=Path(__file__).resolve().parents[2]
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--emulator',type=Path,required=True)
    p.add_argument('--session',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True,help='new directory, includes development-only fixture keys')
    p.add_argument('--server-python',default=sys.executable,help='Python with TLS 1.3 / OpenSSL support')
    p.add_argument('--port',type=int,default=19443)
    p.add_argument('--reuse-fixture',type=Path,help='copy a fixture with the same port, anchor count and chain mode')
    p.add_argument('--anchors',type=int,default=8)
    p.add_argument('--issuer-hash',choices=('sha256','sha384'),default='sha256',
                   help='hash for the signature on the RSA intermediate')
    p.add_argument('--rsa-chain',nargs='?',type=int,choices=(2048,3072,4096),const=4096,
                   help='RSA root bits (default 4096) with an RSA-2048 intermediate and P-256 server')
    p.add_argument('--mips',type=int,default=100)
    p.add_argument('--dragonball-overclock',type=int,choices=range(1,129),metavar='1-128',
                   help='run the full-handshake workload on the DragonBall CLI with the 68K library')
    p.add_argument('--group',choices=('p256','x25519'),help='initial TLS 1.3 key share to benchmark')
    p.add_argument('--server-group',choices=('p256','x25519'),help='override the server group to test retry')
    p.add_argument('--runs',type=int,default=2)
    args=p.parse_args()
    if not args.rsa_chain and args.issuer_hash!='sha256':
        p.error('--issuer-hash sha384 requires --rsa-chain')
    if not (0<args.port<65533 and 0<args.anchors<33 and 0<args.runs<6 and args.mips>0):
        p.error('invalid port, anchors, runs or MIPS')
    group=args.group or ('x25519' if args.dragonball_overclock else 'p256')
    server_group=args.server_group or group
    if not args.dragonball_overclock and (group!='p256' or server_group!='p256'):
        p.error('X25519 is available on the 68K TLS 1.3 engine')
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    fixture=output/'fixture'
    server_options=[]
    if args.reuse_fixture:
        previous=json.loads((args.reuse_fixture/'server.json').read_text())
        if previous['port']!=args.port or previous['trust_anchor_count']!=args.anchors:
            p.error('reused fixture must have the same port and anchor count')
        root_bits = previous.get('rsa_root_bits',4096) if previous.get('rsa_chain') else None
        if root_bits != args.rsa_chain or previous.get('issuer_hash','sha256') != args.issuer_hash:
            p.error('reused fixture must have the same --rsa-chain and --issuer-hash settings')
        shutil.copytree(args.reuse_fixture,fixture)
        # Each invocation needs a fresh log and readiness marker.
        (fixture/'connections.jsonl').unlink(missing_ok=True)
        (fixture/'ready').unlink(missing_ok=True)
        server_options=['--reuse-fixtures']
    if args.rsa_chain:
        server_options.extend(['--rsa-chain',str(args.rsa_chain),'--issuer-hash',args.issuer_hash])
    log=(output/'server.log').open('w')
    process=subprocess.Popen([args.server_python,str(root/'library/bench/handshake-server.py'),
        '--directory',str(fixture),'--port',str(args.port),'--anchors',str(args.anchors),
        '--group',server_group]+server_options,stdout=log,stderr=log)
    try:
        deadline=time.monotonic()+60
        while not (fixture/'ready').exists():
            if process.poll() is not None: raise RuntimeError('TLS fixture failed; see server.log')
            if time.monotonic()>deadline: raise TimeoutError('TLS fixture not ready')
            time.sleep(0.1)
        metadata=json.loads((fixture/'server.json').read_text())
        assert hashlib.sha256((fixture/'trust.pem').read_bytes()).hexdigest()==metadata['trust_sha256']
        targets=['test-prc'] if args.dragonball_overclock else ['benchmark-palm','test']
        library_build=root/'library/build'
        if args.dragonball_overclock and group=='p256':
            targets.append('PALM_TLS_BENCH_P256_KEYSHARE=1')
            library_build=library_build/'p256-keyshare'
        subprocess.run(['make','-C',str(root/'library'),*targets],check=True,
                       stdout=(output/'build.log').open('w'),stderr=subprocess.STDOUT)
        vectors=root/'library/build/bench/handshake_vectors.inc'
        source=fixture/'handshake_vectors.inc'
        vectors.parent.mkdir(parents=True,exist_ok=True)
        if not vectors.exists() or vectors.read_bytes()!=source.read_bytes():
            shutil.copyfile(source,vectors)
        subprocess.run(['make','-C',str(root/'library/bench'),'handshake'],check=True,
                       stdout=(output/'app-build.log').open('w'),stderr=subprocess.STDOUT)
        runner=runpy.run_path(str(root/'library/bench/run-emulator.py'))['run']
        library='PalmTLS68K.prc' if args.dragonball_overclock else 'PalmTLSArm.prc'
        result_flags=[]
        if args.dragonball_overclock:
            result_flags=['--dragonball','--group',server_group,
                          '--client-hellos',str(1 if group==server_group else 2)]
        for index in range(args.runs):
            run=output/('run' if index==0 else f'repeat{index}')
            runner(SimpleNamespace(output=run,session=args.session,emulator=args.emulator,
                library=library_build/'palm'/library,prc=root/'library/build/bench/PalmTLSHandshakeBench.prc',
                mips=args.mips,device='auto',timeout=1200,network=True,handshake=True,
                handshake_fixture=fixture,dragonball_overclock=args.dragonball_overclock))
            summary=subprocess.check_output([sys.executable,str(root/'library/bench/handshake_results.py'),
                str(run/'results.csv'),'--server-log',str(run/'server-connections.jsonl'),*result_flags],text=True)
            (run/'summary.csv').write_text(summary)
            print(summary,flush=True)
    finally:
        process.terminate()
        try: process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill();process.wait()
        log.close()

if __name__=='__main__': main()
