#!/usr/bin/env python3
"""Verify the linked ARM ClearSecret leaf and count its instructions."""
import argparse
import csv
from pathlib import Path
import random
import runpy
import sys

import unicorn as uc

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import Arm

locate = runpy.run_path(str(HERE.parent / '2026-12-08-arm-p256/check-products.py'))['locate']
SIZES = (16, 32, 64, 128, 756, 2048)
LENGTHS = (*range(97), 127, 128, 129, 239, 240, 241, 255, 256, 257,
           511, 512, 513, 755, 756, 757, 1023, 1024, 1025, 2047, 2048)


def check(arm, entry, skew):
    machine, regs = arm.machine, arm.regs
    dest = arm.DATA + 128 + skew
    sp = arm.STACK + 0x10000 - 16
    guard = b'\xa5' * 16
    rng = random.Random(0x434c454152)
    counts = {}
    calls = 0

    def memory(_, access, address, size, value, context):
        assert access == uc.UC_MEM_WRITE, ('unexpected read', address)
        assert dest <= address and address + size <= dest + length, ('bounds', address, size)
        assert size in (1, 2, 4) and address % size == 0, ('alignment', address, size)
        assert value == 0, ('nonzero store', address, value)
        start = address - dest
        covered[start:start + size] = b'\x01' * size
        trace.append((address, size))

    def instruction(_, address, size, context):
        nonlocal executed
        assert machine.reg_read(regs.UC_ARM_REG_SP) == sp, ('stack use', address)
        trace.append(address)
        executed += 1

    machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    machine.hook_add(uc.UC_HOOK_CODE, instruction)
    machine.ctl_remove_cache(arm.CODE, arm.CODE + 0x10000)
    for length in LENGTHS:
        reference = None
        for data in (bytes(length), b'\xff' * length, rng.randbytes(length)):
            machine.mem_write(dest - len(guard), guard + data + guard)
            # Seed volatile registers as well so a missing zero is visible.
            values = [dest, length] + [rng.getrandbits(32) for _ in range(11)]
            for j, word in enumerate(values):
                machine.reg_write(regs.UC_ARM_REG_R0 + j, word)
            machine.reg_write(regs.UC_ARM_REG_SP, sp)
            machine.reg_write(regs.UC_ARM_REG_LR, arm.STOP)
            covered = bytearray(length)
            trace = []
            executed = 0
            machine.emu_start(entry, arm.STOP, count=30_000)
            assert machine.reg_read(regs.UC_ARM_REG_PC) == arm.STOP, ('return', length)
            assert machine.reg_read(regs.UC_ARM_REG_SP) == sp
            for j in range(4, 12):
                assert machine.reg_read(regs.UC_ARM_REG_R0 + j) == values[j], ('register', j)
            # Even an already-zero buffer must receive actual stores.
            assert all(covered), ('missing store', length)
            expected = guard + bytes(length) + guard
            assert machine.mem_read(dest - len(guard), len(expected)) == expected
            if reference is None:
                reference = trace
                counts[length] = executed
            assert trace == reference, ('data-dependent trace', skew, length)
            calls += 1
    return calls, *(counts[n] for n in SIZES)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('object', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('keep Python assertions enabled')
    entry = locate(args.image.read_bytes(), args.object, 'ClearSecret', args.objcopy)
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('cpu', 'offset', 'calls', *(f'instructions_{n}' for n in SIZES)))
    for cpu in ('ti925t', 'pxa255', 'pxa270'):
        for skew in range(4):
            writer.writerow((cpu, skew, *check(Arm(args.image, cpu), entry, skew)))
