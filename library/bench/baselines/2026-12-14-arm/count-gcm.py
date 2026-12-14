#!/usr/bin/env python3
"""Count AES-GCM key preparation, first-use, warm and uncached calls."""
import argparse
import csv
import json
from pathlib import Path
import runpy
import subprocess
import sys

BASE = Path(__file__).resolve().parent.parent
meter = runpy.run_path(str(BASE / '2026-12-03-arm-aes-cache/count-records.py'))['Probe']
from crypto_oracle_test import AES_CACHE_SIZE, AES_KEY_VECTORS, aes_key_setup


def vectors():
    cases = [dict(key=schedule[:size].hex(), nonce=bytes(range(12)).hex(),
                  aad=bytes(range(5)).hex(), plaintext=bytes(range(37)).hex())
             for size, schedule, _ in AES_KEY_VECTORS]
    oracle = BASE.parents[1] / 'tests/aes_oracle.mjs'
    return json.loads(subprocess.check_output(['node', oracle], input=json.dumps(cases).encode()))


def measure(probe, vector, key, offset):
    size, schedule, h = key
    layout = (offset, 'in-place', 0, 0, 0)
    cache = bytearray(AES_CACHE_SIZE)
    values = {}
    for decrypt, op in enumerate(('seal', 'open')):
        values[op + '_cold'] = probe.record(vector, decrypt, *layout, cache, True)
        values[op + '_warm'] = probe.record(vector, decrypt, *layout, cache)
        values[op + '_uncached'] = probe.record(vector, decrypt, *layout)
    probe.instructions = probe.touched = probe.reserved = 0
    aes_key_setup(probe.arm, offset, size, schedule=schedule, h=h, cache=cache)
    values['prepare'] = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('keep assertions enabled')
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(['cpu', 'key_bits', 'request_offset', 'operation'] +
                    [f'{label}_{field}' for label in ('before', 'after')
                     for field in ('instructions', 'touched', 'reserved')])
    cases = vectors()
    assert len(cases) == len(AES_KEY_VECTORS)
    for cpu in ('pxa255', 'pxa270'):
        probes = [meter(path, cpu, stack) for path in (args.before, args.after) for stack in (False, True)]
        for key, vector in zip(AES_KEY_VECTORS, cases):
            for offset in range(4):
                runs = [measure(p, vector, key, offset) for p in probes]
                for op in runs[0]:
                    writer.writerow([cpu, key[0] * 8, offset, op] +
                                    [x for run in runs for x in run[op]])


if __name__ == '__main__':
    main()
