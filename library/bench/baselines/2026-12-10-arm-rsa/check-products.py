#!/usr/bin/env python3
"""Check every pair of one-byte digit counts through the ARM request ABI."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from crypto_oracle_test import Arm, ERROR, LEFT, OUTPUT, RIGHT, request, tfm_digits


def operand(label, size):
    if not size:
        return 0
    raw = hashlib.shake_256(label + size.to_bytes(2, 'big')).digest(2 * size)
    return int.from_bytes(raw, 'little') | (1 << (16 * size - 1))


def check(arm):
    left = [operand(b'left', n) for n in range(256)]
    right = [operand(b'right', n) for n in range(256)]
    a_digits, b_digits = list(map(tfm_digits, left)), list(map(tfm_digits, right))
    valid = rejected = 0
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            data = request(0)
            data[1:3] = bytes((i, j))
            data[LEFT:] = b'\xa5' * (len(data) - LEFT)
            data[LEFT:LEFT + 2*i] = a_digits[i]
            data[RIGHT:RIGHT + 2*j] = b_digits[j]
            expected = data.copy()
            if i + j < 264:
                product = tfm_digits(a * b)
                width = 2 * (i + j)
                expected[OUTPUT:OUTPUT + width] = product.ljust(width, b'\0')
                used = len(product) // 2
                valid += 1
            else:
                used = ERROR
                rejected += 1
            if arm.invoke(data, (i + j) % 4) != used or data != expected:
                raise ValueError(f'return value or guard failure at {i} × {j} digits')
    print(f'{valid} valid lengths and {rejected} oversized pairs passed')


def check_rows(arm, image, obj):
    # This leaf has no relocations. Locate its exact bytes in the tested image.
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'row.bin'
        subprocess.run(['arm-none-eabi-objcopy', '-O', 'binary', '-j', '.text.AddProduct',
                        obj, path], check=True)
        code = path.read_bytes()
    if not code or image.count(code) != 1:
        raise ValueError('cannot uniquely locate AddProduct')
    entry = arm.CODE + image.index(code)
    machine, regs = arm.machine, arm.regs
    row, source = arm.DATA + 64, arm.DATA + 1024
    sp = arm.STACK + 0x10000 - 16
    guard = b'\xa5' * 16
    saved = [0x12345678 + i for i in range(8)]
    for words in range(1, 129):
        size = 4 * words
        mask = (1 << (8 * size)) - 1
        for scale in (0, 0x9e3779b9, 0xffffffff):
            x = operand(b'row', 2 * words) if scale != 0xffffffff else mask
            y = operand(b'source', 2 * words) if scale != 0xffffffff else mask
            total = x + y * scale
            machine.mem_write(row - 16, guard + x.to_bytes(size, 'little') + guard)
            original = guard + y.to_bytes(size, 'little') + guard
            machine.mem_write(source - 16, original)
            machine.mem_write(sp - 52, guard + bytes(36) + guard)
            for i, value in enumerate([row, source, words, scale, *saved]):
                machine.reg_write(regs.UC_ARM_REG_R0 + i, value)
            machine.reg_write(regs.UC_ARM_REG_SP, sp)
            machine.reg_write(regs.UC_ARM_REG_LR, arm.STOP)
            machine.emu_start(entry, arm.STOP, count=2000)
            expected = guard + (total & mask).to_bytes(size, 'little') + guard
            if (machine.reg_read(regs.UC_ARM_REG_PC) != arm.STOP or
                    machine.reg_read(regs.UC_ARM_REG_SP) != sp or
                    machine.reg_read(regs.UC_ARM_REG_R0) != total >> (8 * size) or
                    any(machine.reg_read(regs.UC_ARM_REG_R4 + i) != saved[i] for i in range(8)) or
                    machine.mem_read(sp - 52, 16) != guard or machine.mem_read(sp, 16) != guard or
                    machine.mem_read(source - 16, size + 32) != original or
                    machine.mem_read(row - 16, size + 32) != expected):
                raise ValueError(f'row, carry or register failure at {words} words, scale {scale}')
    print('384 direct row, carry, register and guard checks passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('cpu', choices=('ti925t', 'pxa255', 'pxa270'))
    parser.add_argument('--object', type=Path, help='also test AddProduct in the matching ARM object')
    args = parser.parse_args()
    arm = Arm(args.image, args.cpu)
    if args.object:
        check_rows(arm, args.image.read_bytes(), args.object)
    check(arm)
