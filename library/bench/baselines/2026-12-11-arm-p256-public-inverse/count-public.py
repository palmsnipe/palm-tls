#!/usr/bin/env python3
"""Compare complete requests and check the inputs to the public inversion routine."""
import argparse
import csv
from pathlib import Path
import random
import runpy
import sys

import unicorn as uc

HERE = Path(__file__).resolve().parent
FIELD = HERE.parent / '2026-12-08-arm-p256'
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import G, LEFT, N, OUTPUT, P, RIGHT, SUCCESS, integer, multiply, point, request

locate = runpy.run_path(str(FIELD / 'check-products.py'))['locate']
Probe = runpy.run_path(str(FIELD / 'count-p256.py'))['meter'].Probe


def cases():
    rng = random.Random(0x50323536)
    for i in range(128):
        e, r, s = rng.getrandbits(256), rng.randrange(1, N), rng.randrange(1, N)
        w = pow(s, -1, N)
        data = request(6)
        data[LEFT:LEFT + 96] = integer(e) + integer(r) + integer(s)
        yield 'order', i, data, integer(e * w % N) + integer(r * w % N) + integer(w)

    # Each peer must give the same table inverse input for all scalars.
    for i in range(24):
        peer = multiply(rng.randrange(2, N), G)
        for k in (1, rng.randrange(2, N), N - 1):
            data = request(1)
            data[1] = 1
            data[LEFT:LEFT + 32] = integer(k)
            data[RIGHT:RIGHT + 64] = point(peer)
            yield 'general_affine', i, data, point(multiply(k, peer))

    # No public inversion in private key generation or the final map.
    data = request(21)
    data[LEFT:LEFT + 40] = bytes(range(40, 0, -1))
    k = int.from_bytes(data[LEFT:LEFT + 40], 'big') % N
    yield 'keygen', 0, data, integer(k) + point(multiply(k, G))
    data = request(5)
    x, y = G
    data[RIGHT:RIGHT + 96] = b''.join(integer((v << 256) % P) for v in (4 * x, 8 * y, 2))
    yield 'map', 0, data, point(G)


def measure(probe, index, template, result):
    data = template.copy()
    data[OUTPUT:] = b'\xa5' * (len(data) - OUTPUT)
    expected = data.copy()
    expected[OUTPUT:OUTPUT + len(result)] = result
    probe.instructions = 0
    assert probe.arm.invoke(data, index % 4) == SUCCESS and data == expected
    assert probe.instructions > 0
    return probe.instructions


def compare(cpu, args, entry, vectors, writer):
    before, after = (Probe(image, cpu, False) for image in (args.baseline, args.candidate))
    calls = []
    expected_z = {}

    def entered(machine, address, size, context):
        def words(reg, offset=0):
            ptr = machine.reg_read(after.arm.regs.UC_ARM_REG_R0 + reg)
            return int.from_bytes(machine.mem_read(ptr + offset, 32), 'little')
        calls.append((words(0), words(0, 32), words(2)))

    machine = after.arm.machine
    machine.hook_add(uc.UC_HOOK_CODE, entered, begin=entry, end=entry)
    machine.ctl_remove_cache(after.arm.CODE, after.arm.CODE + 0x10000)
    for index, (name, case, data, result) in enumerate(vectors):
        calls.clear()
        counts = [measure(probe, index, data, result) for probe in (before, after)]
        if name == 'order':
            s = int.from_bytes(data[LEFT + 64:LEFT + 96], 'big')
            assert calls == [(s, 1, N)]
        elif name == 'general_affine':
            z = calls[0][0]
            assert 0 < z < P and calls == [(expected_z.setdefault(case, z), (1 << 512) % P, P)]
        else:
            assert not calls
        writer.writerow((cpu, name, case, index % 4, len(calls), *counts))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('object', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('enable Python assertions for this check')
    entry = locate(args.candidate.read_bytes(), args.object, 'InvertPublic', args.objcopy)
    vectors = list(cases())
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('cpu', 'case', 'input', 'offset', 'public_inversions',
                     'baseline_instructions', 'candidate_instructions'))
    for cpu in ('pxa255', 'pxa270'):
        compare(cpu, args, entry, vectors, writer)
