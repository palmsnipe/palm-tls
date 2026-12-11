#!/usr/bin/env python3
"""Compare native branch and address traces for nonzero P-256 keygen draws."""
import argparse
import csv
import hashlib
import struct
import sys
from pathlib import Path

import unicorn as uc

library = next(p for p in Path(__file__).resolve().parents
               if (p / 'tests/crypto_oracle_test.py').is_file())
sys.path.insert(0, str(library / 'tests'))
from crypto_oracle_test import (
    LEFT,
    OUTPUT,
    SUCCESS,
    Arm,
    G,
    N,
    integer,
    multiply,
    point,
    request,
)


def traces(image, cpu):
    backend = Arm(image, cpu)
    machine = backend.machine
    samples = [1, N - 1, N + 1, 1 << 256, (N << 64) - 1, (N << 64) + 1,
               (1 << 320) - 1, int.from_bytes(bytes(range(40, 0, -1)), 'big')]

    def block(_, address, size, context):
        nonlocal blocks
        blocks += 1
        digest.update(struct.pack('<BII', 0, address, size))

    def memory(_, access, address, size, value, context):
        nonlocal accesses, depth
        accesses += 1
        digest.update(struct.pack('<BII', access, address, size))
        if backend.STACK <= address < backend.STACK + 0x10000:
            depth = max(depth, backend.STACK + 0x10000 - address)

    machine.hook_add(uc.UC_HOOK_BLOCK, block)
    machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    machine.ctl_remove_cache(backend.CODE, backend.CODE + 0x10000)
    first = None
    for k in samples:
        data = request(21)
        data[LEFT:LEFT + 40] = k.to_bytes(40, 'big')
        expected = data.copy()
        expected[OUTPUT:OUTPUT + 96] = integer(k % N) + point(multiply(k % N, G))
        blocks = accesses = depth = 0
        digest = hashlib.sha256()
        assert backend.invoke(data) == SUCCESS
        assert data == expected
        current = (blocks, accesses, depth, digest.hexdigest())
        if first is None:
            first = current
        assert blocks and accesses and depth and first == current, (cpu, k, first, current)
    return (cpu, len(samples), *first)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('armc', type=Path)
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('cpu', 'draws', 'basic_blocks', 'data_accesses', 'stack_access_bytes',
                  'control_and_address_sha256'))
    for cpu in ('ti925t', 'pxa255', 'pxa270'):
        out.writerow(traces(args.armc, cpu))
