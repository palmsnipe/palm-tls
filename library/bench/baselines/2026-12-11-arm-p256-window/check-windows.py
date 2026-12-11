#!/usr/bin/env python3
"""Exercise every signed digit in every P-256 window in the extracted ARMlet."""
import argparse
import csv
import runpy
import sys
from pathlib import Path

import unicorn as uc

HERE = Path(__file__).resolve().parent
FIELD = HERE.parent / '2026-12-08-arm-p256'
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import (
    LEFT,
    OUTPUT,
    RIGHT,
    SUCCESS,
    Arm,
    G,
    N,
    integer,
    multiply,
    point,
    request,
)

locate = runpy.run_path(str(FIELD / 'check-products.py'))['locate']
affine = runpy.run_path(str(FIELD / 'count-p256.py'))['affine']


def vectors():
    # Vary each 5-bit group across all 32 codes. Adjacent groups differ,
    # keeping even the scalar with a leading 11111 below the group order.
    for seed in range(32):
        k = 1 + sum(((seed + i) % 32) << (5 * i + 1) for i in range(51))
        assert 0 < k < N and k % 2
        # Reconstruct from the high end by integer differences, independent
        # of the ARM code's bit extraction and row complement.
        prefix = 1
        digits = []
        for i in reversed(range(51)):
            current = (k >> (5 * i)) | 1
            digits.append(current - 32 * prefix)
            prefix = current
        assert prefix == k
        peer = multiply(7 + seed, G)
        for scalar in (k, N - k):
            yield scalar, peer, digits, point(multiply(scalar, peer))


def verify(arm, selector, cases):
    rows = []
    regs = arm.regs

    def entered(cpu, address, size, context):
        assert cpu.reg_read(regs.UC_ARM_REG_R3) == 96
        sp = cpu.reg_read(regs.UC_ARM_REG_SP)
        assert int.from_bytes(cpu.mem_read(sp, 4), 'little') == 16
        rows.append(cpu.reg_read(regs.UC_ARM_REG_R2))

    arm.machine.hook_add(uc.UC_HOOK_CODE, entered, begin=selector, end=selector)
    seen = set()
    calls = 0
    for index, (scalar, peer, digits, expected) in enumerate(cases):
        want = [abs(d) // 2 for d in digits for _ in range(2)]  # X and Y
        for mapped in (False, True):
            data = request(1)
            data[1] = mapped
            data[LEFT:LEFT + 32] = integer(scalar)
            data[RIGHT:RIGHT + 64] = point(peer)
            data[OUTPUT:] = b'\xa5' * (len(data) - OUTPUT)
            original = data.copy()
            rows.clear()
            assert arm.invoke(data, index % 4) == SUCCESS
            assert rows == want
            end = OUTPUT + (64 if mapped else 96)
            assert data[:OUTPUT] == original[:OUTPUT] and data[end:] == original[end:]
            result = data[OUTPUT:end]
            assert (result if mapped else affine(result)) == expected
            calls += len(rows)
        seen.update(enumerate(digits))
    assert seen == {(i, d) for i in range(51) for d in range(-31, 32, 2)}
    return len(seen), calls


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('object', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('enable Python assertions for this check')
    entry = locate(args.image.read_bytes(), args.object, 'SelectPrivateCoordinate', args.objcopy)
    tests = list(vectors())
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('cpu', 'peers', 'scalar_products', 'window_digit_pairs', 'coordinate_scans'))
    for model in ('ti925t', 'pxa255', 'pxa270'):
        out.writerow((model, len(tests) // 2, len(tests) * 2,
                      *verify(Arm(args.image, model), entry, tests)))
