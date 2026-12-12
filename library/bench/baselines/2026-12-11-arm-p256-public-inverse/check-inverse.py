#!/usr/bin/env python3
"""Check the linked ARM InvertPublic leaf against Python modular inverses."""
import argparse
import csv
from pathlib import Path
import random
import runpy
import statistics
import sys

import unicorn as uc

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import Arm, N, P

locate = runpy.run_path(str(HERE.parent / '2026-12-08-arm-p256/check-products.py'))['locate']


def vectors(modulus):
    # Exercise long initial shifts and long runs of zeros after subtraction.
    edges = {1, 2, 3, modulus - 1, modulus - 2, modulus - 3,
             modulus // 2, modulus // 2 + 1, int('aa' * 32, 16)}
    for bit in range(32, 256, 32):
        for shift in (bit - 1, bit, bit + 1):
            edges.update((1 << shift, modulus - (1 << shift)))
        edges.update(((1 << bit) - 1, (1 << bit) + 1))
    edges.update((1 << 255, modulus - (1 << 255)))
    yield 'edges', sorted(edges)
    rng = random.Random(0x504256)
    yield 'random', [rng.randrange(1, modulus) for _ in range(256)]


def little(value):
    return value.to_bytes(32, 'little')


def check(arm, entry, modulus, scale, values):
    machine, regs = arm.machine, arm.regs
    sp = arm.STACK + 0x10000 - 16
    rng = random.Random(0x41524d)
    counts = []
    depth = 0

    def block(_, address, size, context):
        nonlocal instructions
        instructions += size // 4

    def stack(_, kind, address, size, data, context):
        nonlocal depth
        depth = max(depth, sp - address)

    hooks = [machine.hook_add(uc.UC_HOOK_BLOCK, block),
             machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, stack,
                              begin=arm.STACK, end=sp + 15)]
    machine.ctl_remove_cache(arm.CODE, arm.CODE + 0x10000)
    for i, value in enumerate(values):
        assert 0 < value < modulus
        base = arm.DATA + 4 * (i % 4)
        first, second, prime = base + 16, base + 112, base + 208
        data = bytearray(b'\xa5' * 256)
        data[16:80] = little(value) + little(scale)
        data[112:176] = little(modulus) + little(0)
        data[208:240] = little(modulus)
        machine.mem_write(base, bytes(data))
        machine.mem_write(sp - 144, b'\x5a' * 160)
        saved = [rng.getrandbits(32) for _ in range(8)]
        for j, word in enumerate([first, second, prime, 0xbadbeef, *saved, 0xa5a5a5a5]):
            machine.reg_write(regs.UC_ARM_REG_R0 + j, word)
        machine.reg_write(regs.UC_ARM_REG_SP, sp)
        machine.reg_write(regs.UC_ARM_REG_LR, arm.STOP)
        instructions = 0
        machine.emu_start(entry, arm.STOP, count=200_000)
        assert machine.reg_read(regs.UC_ARM_REG_PC) == arm.STOP and instructions > 0, value
        result = machine.reg_read(regs.UC_ARM_REG_R0)
        assert result in (first + 32, second + 32), ('pointer', value)
        expected = scale * pow(value, -1, modulus) % modulus
        assert machine.mem_read(result, 32) == little(expected), ('inverse', value)
        for start, end in ((0, 16), (80, 112), (176, 256)):
            assert machine.mem_read(base + start, end - start) == data[start:end], ('guard', value)
        assert machine.reg_read(regs.UC_ARM_REG_SP) == sp and depth <= 128
        assert machine.mem_read(sp - 144, 16) == machine.mem_read(sp, 16) == b'\x5a' * 16
        assert all(machine.reg_read(regs.UC_ARM_REG_R4 + j) == saved[j] for j in range(8))
        counts.append(instructions)
    for hook in hooks:
        machine.hook_del(hook)
    return len(counts), min(counts), statistics.median(counts), max(counts), depth


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('object_file', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('these checks require Python assertions')
    entry = locate(args.image.read_bytes(), args.object_file, 'InvertPublic', args.objcopy)
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('cpu', 'modulus', 'set', 'calls', 'min_instructions',
                     'median_instructions', 'max_instructions', 'stack_access_bytes'))
    for cpu in ('ti925t', 'pxa255', 'pxa270'):
        arm = Arm(args.image, cpu)
        for name, modulus, scale in (('n', N, 1), ('p', P, (1 << 512) % P)):
            for label, values in vectors(modulus):
                writer.writerow((cpu, name, label, *check(arm, entry, modulus, scale, values)))


if __name__ == '__main__':
    main()
