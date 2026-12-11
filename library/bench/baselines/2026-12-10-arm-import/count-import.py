#!/usr/bin/env python3
"""Check the linked Palm ARM profiles' 68K importer and count guest instructions."""
import argparse
import csv
from hashlib import shake_256
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn.m68k_const import UC_M68K_REG_A7

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from binary_import_test import oracle
from p256_fixed_68k_test import M68k


def check(machine, capacity, data, length, offset):
    src, dst = 0x101000 + offset, 0x110002
    cpu = machine.cpu
    raw = b'OK' + data + b'OK'
    cpu.mem_write(src - 2, raw)
    cpu.mem_write(dst - 2, b'OK' + b'\xa5' * (4 + 2 * capacity) + b'OK')
    args = struct.pack('>IIh', dst, src if data else 0, length)
    status, _ = machine.invoke('fp_read_unsigned_bin', args, False)
    expected, used, sign, digits = oracle(data, length, capacity, -98)
    assert status == (expected & 0xffff)
    result = struct.pack(f'>HH{capacity}H', used, sign, *digits)
    assert cpu.mem_read(dst - 2, len(result) + 4) == b'OK' + result + b'OK'
    assert cpu.mem_read(src - 2, len(raw)) == raw
    assert cpu.reg_read(UC_M68K_REG_A7) == machine.STACK + 4


def measure(path, nm, capacity):
    machine = M68k(path, nm)
    limit = capacity * 2
    # Compare the complete digit arrays at the boundary, including FP_VAL's
    # partial result. The measured inputs below all fit without truncation.
    for length in (-32768, -1, 0):
        check(machine, capacity, b'', length, 0)
    for length in (1, 2, 3, 31, 33, limit - 1, limit, limit + 1, 32767):
        for fill in (0, 255):
            check(machine, capacity, bytes([fill]) * length, length, length % 4)

    def step(cpu, address, size, user):
        nonlocal instructions, shifts
        instructions += 1
        shifts += address == shift

    def write(cpu, access, address, size, value, user):
        nonlocal stack
        stack = max(stack, machine.STACK - address)

    shift = machine.symbols['fp_mul_2d']
    machine.cpu.ctl_flush_tb()
    machine.cpu.hook_add(uc.UC_HOOK_CODE, step)
    machine.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write,
                         begin=machine.STACK - 4096, end=machine.STACK - 1)
    for length in (32, 48, 256, 384, 512):
        value = bytearray(shake_256(b'PalmTLS import').digest(length))
        value[0] |= 0x80
        for prefix in (0, 1):
            data = bytes(prefix) + bytes(value)
            instructions = shifts = stack = 0
            check(machine, capacity, data, len(data), prefix)
            yield length * 8, prefix, instructions, shifts, stack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'nm'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('engine', 'build', 'bits', 'leading_zero_bytes', 'instructions',
                  'shift_calls', 'stack_depth_bytes'))
    for engine, filename, capacity in [('tls11', 'library-tls11.elf', 264),
                                       ('tls12', 'library.elf', 264),
                                       ('tls13', 'library-tls13.elf', 520),
                                       ('browser', 'library-browser.elf', 520)]:
        for build in ('baseline', 'candidate'):
            for row in measure(getattr(args, build) / filename, args.nm, capacity):
                bits, prefix, _, shifts, _ = row
                assert shifts == (bits // 8 + prefix if build == 'baseline' else 0)
                out.writerow((engine, build, *row))


if __name__ == '__main__':
    main()
