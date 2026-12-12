#!/usr/bin/env python3
"""Check the linked ARM PolyPadded leaf against independent integer arithmetic."""
import argparse
import csv
import hashlib
from pathlib import Path
import random
import runpy
import struct
import sys

import unicorn as uc

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import Arm

locate = runpy.run_path(str(HERE.parent / '2026-12-08-arm-p256/check-products.py'))['locate']
P = (1 << 130) - 5
CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffff


def padded(h, r, data):
    for pos in range(0, len(data), 16):
        value = int.from_bytes(data[pos:pos + 16], 'little') + (1 << 128)
        h = (h + value) * r % P
    return h % P


def check(arm, entry, skew):
    machine, regs = arm.machine, arm.regs
    base = arm.DATA + 128
    poly = base + 16
    src = base + 128 + skew
    sp = arm.STACK + 0x10000 - 16
    rng = random.Random(0x1305)
    depth = 0
    count = 0

    def memory(_, access, address, size, value, context):
        nonlocal depth
        assert address % size == 0, ('unaligned', address, size)
        if arm.STACK <= address < sp:
            depth = max(depth, sp - address)
            assert depth <= 64 and address + size <= sp
        elif src <= address < src + len(data):
            assert access == uc.UC_MEM_READ and address + size <= src + len(data)
        elif access == uc.UC_MEM_WRITE:
            assert poly + 16 <= address and address + size <= poly + 36
        else:
            assert poly <= address and address + size <= poly + 36
        trace.update(struct.pack('<BII', access, address, size))

    def block(_, address, size, context):
        trace.update(struct.pack('<BII', 0, address, size))

    machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    machine.hook_add(uc.UC_HOOK_BLOCK, block)
    machine.ctl_remove_cache(arm.CODE, arm.CODE + 0x10000)
    for length in (*range(64), 127, 128, 129, 511, 512, 513, 16384):
        random_data = rng.randbytes(length)
        # A maximal high limb plus an incoming carry and the implicit
        # block bit makes h4=6. Include a zero key and folds around p.
        cases = [(0, 0, bytes(length)),
                 ((5 << 128) - 1, CLAMP, b'\xff' * length),
                 (P - 1, 4, b'\xff' * length),
                 (P, 1, random_data),
                 (rng.randrange(P), rng.getrandbits(128) & CLAMP, random_data)]
        reference = None
        for initial, r, data in cases:
            buffer = bytearray(b'\xa5' * (160 + length))
            buffer[16:52] = r.to_bytes(16, 'little') + initial.to_bytes(20, 'little')
            buffer[src - base:src - base + length] = data
            machine.mem_write(base, bytes(buffer))
            machine.mem_write(sp - 80, b'\x5a' * 96)
            saved = [rng.getrandbits(32) for _ in range(8)]
            for j, word in enumerate([poly, src, length, 0, *saved, 0]):
                machine.reg_write(regs.UC_ARM_REG_R0 + j, word)
            machine.reg_write(regs.UC_ARM_REG_SP, sp)
            machine.reg_write(regs.UC_ARM_REG_LR, arm.STOP)
            trace = hashlib.sha256()
            machine.emu_start(entry, arm.STOP, count=200_000)
            assert machine.reg_read(regs.UC_ARM_REG_PC) == arm.STOP
            assert machine.reg_read(regs.UC_ARM_REG_SP) == sp
            assert all(machine.reg_read(regs.UC_ARM_REG_R4 + j) == saved[j] for j in range(8))
            assert machine.mem_read(sp - 80, 16) == machine.mem_read(sp, 16) == b'\x5a' * 16
            result = machine.mem_read(base, len(buffer))
            h = int.from_bytes(result[32:52], 'little')
            assert h >> 128 <= 4 and h % P == padded(initial, r, data)
            if length:
                buffer[32:52] = result[32:52]
            assert result == buffer
            if reference is None:
                reference = trace.digest()
            assert trace.digest() == reference
            count += 1
    return count, depth


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('object', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('keep Python assertions enabled')
    entry = locate(args.image.read_bytes(), args.object, 'PolyPadded', args.objcopy)
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('cpu', 'input_offset', 'calls', 'stack_access_bytes'))
    for cpu in ('ti925t', 'pxa255', 'pxa270'):
        for skew in range(4):
            writer.writerow((cpu, skew, *check(Arm(args.image, cpu), entry, skew)))
