#!/usr/bin/env python3
"""Measure short ChaCha20-Poly1305 records with the December paired and instruction probes."""
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

BASE = Path(__file__).resolve().parent.parent
TESTS = BASE.parents[1] / 'tests'


def load(path):
    spec = importlib.util.spec_from_file_location('probe', BASE / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def records(sizes):
    inputs = [dict(key=bytes(range(32)).hex(), nonce=bytes(range(12)).hex(),
                   aad=bytes(range(13)).hex(), plaintext=bytes(i % 256 for i in range(n)).hex())
              for n in sizes]
    return json.loads(subprocess.check_output(['node', TESTS / 'chacha_oracle.mjs'],
                                              input=json.dumps(inputs).encode()))


def vectors():
    short, full = records((37, 63))
    assert short['ciphertext'] == full['ciphertext'][:37 * 2]
    state = b'expand 32-byte k' + bytes(range(32)) + bytes(4) + bytes(range(12))
    values = dict(kState=b''.join(state[i:i + 4][::-1] for i in range(0, 64, 4)),
                  kCiphertext=bytes.fromhex(full['ciphertext']),
                  kTag37=bytes.fromhex(short['tag']), kTag63=bytes.fromhex(full['tag']))
    return ''.join(f'static const unsigned char {name}[] = {{' + ','.join(map(str, data)) + '};\n'
                   for name, data in values.items())


def paired(args):
    probe = load('2026-12-11-arm-poly1305/paired.py')
    probe.OPERATIONS = ('chacha_seal_37', 'chacha_seal_63', 'chacha_open_63')
    probe.ITERATIONS = (8192,) * 3
    probe.LENGTHS = (37, 63, 63)
    probe.vectors = vectors
    probe.BATCH = probe.BATCH.replace('512', '37').replace('16384', '63')
    probe.PAIRS = (probe.PAIRS.replace('512', '37').replace('16384', '63')
                  .replace('op == 0 ? 1024 : 128', '8192'))
    probe.execute(args.work.resolve(), args.before, args.after, 'check' if args.check else 'all')


def count(args):
    probe = load('2026-12-08-arm-chacha-poly/count-records.py')
    writer = csv.writer(sys.stdout, lineterminator='\n')
    fields = ('touched', 'reserved') if args.stack else ('instructions',)
    writer.writerow(['cpu', 'op', 'bytes', 'layout', 'request', 'src', 'dst', 'aad'] +
                    [f'{label}_{field}' for label in ('before', 'after') for field in fields])
    sizes = (37, 63) if args.stack else (0, 3, 7, 16, 37, 63, 64, 65, 511, 16384)
    cases = records(sizes)
    for cpu in ('pxa255', 'pxa270'):
        images = [probe.meter.Probe(path, cpu, args.stack) for path in (args.before, args.after)]
        for size, vector in zip(sizes, cases):
            for decrypt in (False, True):
                for layout, skew, src, dst in [('disjoint', 0, 0, 0), ('in-place', 1, 1, 1),
                                               ('in-place', 2, 2, 2), ('in-place', 3, 3, 3),
                                               ('disjoint', 1, 2, 3)]:
                    row = [cpu, 'open' if decrypt else 'seal', size, layout, skew, src, dst, skew]
                    for image in images:
                        row.extend(probe.measure(image, vector, decrypt, skew, layout, src, dst, skew))
                    writer.writerow(row)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--work', type=Path, help='time paired PRCs instead of counting flat binaries')
    parser.add_argument('--check', action='store_true', help='recheck a completed paired run')
    parser.add_argument('--stack', action='store_true', help='measure stack instead of instructions')
    args = parser.parse_args()
    if not __debug__ or (args.check and not args.work) or (args.stack and args.work):
        parser.error('enable assertions and choose a single measurement mode')
    paired(args) if args.work else count(args)
