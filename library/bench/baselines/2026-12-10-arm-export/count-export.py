#!/usr/bin/env python3
"""Check the linked ARM profiles' 68K exporter with a bounded test heap."""
import argparse
import csv
from hashlib import shake_256
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn.m68k_const import UC_M68K_REG_A7

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from p256_variable_68k_test import Agreement


class Exporter(Agreement):
    """Reuse the Palm ELF loader and allocator hooks from the ECDH tests."""

    def allocate(self, *args):
        self.allocated += self.stack_argument()
        super().allocate(*args)

    def check(self, capacity, value, used, offset=0, overlap=False):
        self.allocated = 0
        src = self.SCALAR
        dst = (src + 4 if overlap else self.OUTPUT) + offset
        n = (value.bit_length() + 7) // 8
        expected = value.to_bytes(n or int(used > 0), 'big')
        words = [(value >> (16 * i)) & 65535 for i in range(used)]
        data = struct.pack(f'>HH{used}H', used, 1, *words)
        data += b'\xa5' * (2 * (capacity - used))
        source = bytearray(b'OK' + data + b'OK')
        self.cpu.mem_write(src - 2, bytes(source))
        if overlap:
            start = dst - src + 2
            source[start:start + len(expected)] = expected
        else:
            self.cpu.mem_write(dst - 2, b'OK' + b'\xa5' * len(expected) + b'OK')
        status, _ = self.invoke('fp_to_unsigned_bin', (src, dst), False)
        assert status == 0 and not self.allocations
        assert self.cpu.reg_read(UC_M68K_REG_A7) == self.STACK + 4
        assert self.cpu.mem_read(src - 2, len(source)) == source
        if not overlap:
            assert self.cpu.mem_read(dst - 2, len(expected) + 4) == b'OK' + expected + b'OK'


def measure(path, nm, capacity, fast):
    machine = Exporter(path, nm)
    # Guard against writing a byte for canonical zero or exporting stale
    # unused words. A noncanonical zero with positive used emits one byte.
    for value, used in ((0, 0), (0, 3), (1, 4), (255, 1), (256, 1),
                        (65535, 1), (1 << (16 * capacity - 1), capacity)):
        machine.check(capacity, value, used, 1)
    for offset in (-3, -1, 0, 1, 3):
        machine.check(capacity, 0x123456789abcdef, 4, offset, overlap=True)
        assert machine.allocated == 4 + 2 * capacity

    def step(cpu, address, size, user):
        nonlocal instructions, shifts
        instructions += 1
        shifts += address == shift

    def write(cpu, access, address, size, value, user):
        nonlocal stack
        stack = max(stack, machine.STACK - address)

    shift = machine.symbols['fp_div_2d']
    machine.cpu.ctl_flush_tb()
    machine.cpu.hook_add(uc.UC_HOOK_CODE, step)
    machine.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write,
                         begin=machine.STACK - 4096, end=machine.STACK - 1)
    for length in (31, 32, 48, 256, 384, 512):
        raw = shake_256(b'PalmTLS export').digest(length)
        value = int.from_bytes(raw, 'big') | (1 << (length * 8 - 1))
        for offset in (0, 1):
            instructions = shifts = stack = 0
            machine.check(capacity, value, (length + 1) // 2, offset)
            assert shifts == (0 if fast else length)
            assert machine.allocated == (0 if fast else 4 + 2 * capacity)
            yield length, offset, instructions, shifts, machine.allocated, stack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'nm'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('engine', 'build', 'bytes', 'offset', 'instructions',
                  'shift_calls', 'heap_bytes', 'stack_depth_bytes'))
    for engine, filename, capacity in [('tls11', 'library-tls11.elf', 264),
                                       ('tls12', 'library.elf', 264),
                                       ('tls13', 'library-tls13.elf', 520),
                                       ('browser', 'library-browser.elf', 520)]:
        for build in ('baseline', 'candidate'):
            path = getattr(args, build) / filename
            for row in measure(path, args.nm, capacity, build == 'candidate'):
                out.writerow((engine, build, *row))


if __name__ == '__main__':
    main()
