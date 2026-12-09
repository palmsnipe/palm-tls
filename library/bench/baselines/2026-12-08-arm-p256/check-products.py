#!/usr/bin/env python3
"""Check P-256 products, aliases and scratch erasure in the benchmarked ARMlet."""
import argparse
from pathlib import Path
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from crypto_oracle_test import Arm, P

R_INVERSE = pow(1 << 256, -1, P)


def locate(image, obj, name, objcopy):
    # These leaf routines have no relocations. Locate the exact machine code
    # in the extracted image without relying on a particular section order.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / name
        subprocess.run([objcopy, '-O', 'binary', '-j', '.text.' + name, obj, path], check=True)
        code = path.read_bytes()
    if not code or image.count(code) != 1:
        raise ValueError(f'cannot locate a unique copy of {name} in the ARMlet')
    return Arm.CODE + image.index(code)


def check(arm, entry, square):
    rng = random.Random(0x434c454152)
    edges = [0, 1, 2, 3, P - 1, P - 2, P - 3, (1 << 255) - 1, 1 << 255,
             int('aa' * 32, 16)]
    pairs = [(x, y) for x in edges for y in edges]
    pairs.extend((rng.randrange(P), rng.randrange(P)) for _ in range(256))
    machine, regs = arm.machine, arm.regs
    sp = arm.STACK + 0x10000 - 16
    calls = 0
    for i, (x, y) in enumerate(pairs):
        base = arm.DATA + 4 * (i % 4)
        left, right = base + 64, base + 128
        saved = [rng.getrandbits(32) for _ in range(8)]
        result = (x * (x if square else y) * R_INVERSE % P).to_bytes(32, 'little')
        for dest in ([base + 192, left] if square else [base + 192, left, right]):
            data = bytearray([0xa5]) * 256
            data[64:96] = x.to_bytes(32, 'little')
            data[128:160] = y.to_bytes(32, 'little')
            machine.mem_write(base, bytes(data))
            data[dest - base:dest - base + 32] = result
            # 16-byte guards enclose 64 bytes of product and 40 saved bytes.
            machine.mem_write(sp - 120, b'\xa5' * 136)
            for j, value in enumerate([dest, left, right, 0xbadbeef, *saved, 0xa5a5a5a5]):
                machine.reg_write(regs.UC_ARM_REG_R0 + j, value)
            machine.reg_write(regs.UC_ARM_REG_SP, sp)
            machine.reg_write(regs.UC_ARM_REG_LR, arm.STOP)
            machine.emu_start(entry, arm.STOP, count=512)
            assert machine.reg_read(regs.UC_ARM_REG_PC) == arm.STOP
            assert machine.reg_read(regs.UC_ARM_REG_SP) == sp
            assert machine.mem_read(base, 256) == data, ('product or guard', i, dest)
            assert machine.mem_read(sp - 120, 16) == machine.mem_read(sp, 16) == b'\xa5' * 16
            assert machine.mem_read(sp - 104, 64) == bytes(64), ('product scratch', i)
            assert all(machine.reg_read(regs.UC_ARM_REG_R4 + j) == saved[j] for j in range(8))
            assert all(machine.reg_read(regs.UC_ARM_REG_R0 + j) == 0 for j in (1, 2, 3, 12))
            calls += 1
    return calls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('object_file', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('these checks require Python assertions')
    for name in ('FeMultiply', 'FeSquare'):
        entry = locate(args.image.read_bytes(), args.object_file, name, args.objcopy)
        for cpu in ('ti925t', 'pxa255', 'pxa270'):
            calls = check(Arm(args.image, cpu), entry, name == 'FeSquare')
            print(f'{cpu} {name} passed {calls} calls')


if __name__ == '__main__':
    main()
