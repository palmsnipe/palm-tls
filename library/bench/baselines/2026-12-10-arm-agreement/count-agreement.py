#!/usr/bin/env python3
"""Exercise both sides of the linked Palm P-256 ECDH bridge under Unicorn."""
import argparse
import csv
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn import m68k_const as regs

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from crypto_oracle_test import Arm, ERROR, G, N, P, LEFT, OUTPUT, REQUEST_SIZE, multiply
from p256_variable_68k_test import Agreement, B


def word(value):
    return struct.pack('>I', value)


class Engine(Agreement):
    KEY, LENGTH, DOMAIN, REQUEST = 0x103002, 0x105000, 0x105100, 0x106800

    def __init__(self, elf, nm, arm, capacity):
        super().__init__(elf, nm)
        self.arm = arm
        self.size = 4 + capacity * 2
        self.cpu.mem_write(self.symbols['gArmletEnabled'], b'\1')
        self.cpu.mem_write(self.symbols['gArmletEntryP'], word(arm.CODE))
        self.cpu.mem_write(self.symbols['gRequestP'], word(self.REQUEST))
        self.cpu.hook_add(uc.UC_HOOK_INTR, self.trap)
        self.cpu.hook_add(uc.UC_HOOK_CODE, self.step)
        self.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, self.write,
                          begin=self.STACK - 4096, end=self.STACK - 1)

    def step(self, cpu, address, size, data):
        self.instructions += 1

    def write(self, cpu, access, address, size, value, data):
        self.stack = max(self.stack, self.STACK - address)

    def allocate(self, *args):
        self.sizes.append(self.stack_argument())
        super().allocate(*args)

    def trap(self, cpu, number, data):
        pc = cpu.reg_read(regs.UC_M68K_REG_PC)
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        trap, selector = struct.unpack('>HH', cpu.mem_read(pc, 4))
        assert number == 47 and trap == 0x4e4f, (number, hex(pc), hex(trap))
        a, b, c = struct.unpack('>III', cpu.mem_read(sp, 12))
        status = 0
        if selector == 0xa027:  # MemSet
            assert b <= 4096
            cpu.mem_write(a, bytes([c >> 24]) * b)
        elif selector == 0xa026:  # MemMove
            assert c <= 4096
            cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
        elif selector == 0xa45a:  # PceNativeCall
            assert (a, b) == (self.arm.CODE, self.REQUEST)
            request = cpu.mem_read(b, REQUEST_SIZE)
            self.calls.append((request[3], request[1]))
            status = self.arm.invoke(request)
            if self.fail and len(self.calls) == 1:
                status = ERROR
                request[OUTPUT:OUTPUT+64] = b'\xa5' * 64
            cpu.mem_write(b, bytes(request))
        else:
            raise AssertionError(hex(selector))
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def load_number(self, address, value):
        count = (value.bit_length() + 15) // 16
        digits = [(value >> (16 * i)) & 65535 for i in range(count)]
        raw = struct.pack(f'>HH{count}H', count, 0, *digits)
        self.cpu.mem_write(address, raw.ljust(self.size, b'\0'))

    def check(self, fast, scalar, peer, capacity=32, rng=True, fail=False, copy=False):
        cpu, key, point, out = self.cpu, self.KEY, self.POINT, self.OUTPUT + 1
        # Palm ecc_key: private type, index 0, state, flags, dp, heap,
        # three inline TFM coordinates and a point flag, private k, rng.
        curve = self.symbols['ecc_sets']
        assert cpu.mem_read(curve, 4) == bytes.fromhex('00200007')
        if copy:
            cpu.mem_write(self.DOMAIN, bytes(cpu.mem_read(curve, 46)))
            curve = self.DOMAIN
        off = 20 + 3 * self.size
        cpu.mem_write(key, struct.pack('>HHHIII', 2, 0, 0, 0, curve, 0))
        self.load_number(key + off, scalar)
        cpu.mem_write(key + off + self.size, word(1 if rng else 0))
        for i, value in enumerate((*peer, 1)):
            self.load_number(point + i * self.size, value)
        original = cpu.mem_read(point, 3 * self.size)
        cpu.mem_write(out - 1, b'!' + b'\xa5' * 32 + b'!')
        cpu.mem_write(self.LENGTH, word(capacity))
        self.stack = self.instructions = 0
        self.calls, self.sizes, self.fail = [], [], fail
        code, _ = self.invoke('wc_ecc_shared_secret_ex', (key, point, out, self.LENGTH), False)
        assert not self.allocations and cpu.mem_read(point, len(original)) == original
        assert cpu.reg_read(regs.UC_M68K_REG_A7) == self.STACK + 4
        error = -236 if not rng else -132 if capacity < 32 else 0
        assert code == error & 65535, (code, error)
        assert cpu.mem_read(self.LENGTH, 4) == word(32 if rng else 0)
        expected = b'\xa5' * 32 if error else multiply(scalar, peer)[0].to_bytes(32, 'big')
        assert cpu.mem_read(out - 1, 34) == b'!' + expected + b'!'
        direct = fast and not error and not copy
        calls = [(1, 1)] if direct else []
        if rng and (not direct or fail):
            calls += [(1, 0), (5, 0)]
        assert self.calls == calls, self.calls
        if direct and not fail:
            assert not self.sizes
            assert cpu.mem_read(self.REQUEST + LEFT, 32) == bytes(32)
            assert cpu.mem_read(self.REQUEST + OUTPUT, 64) == bytes(64)
        else:
            assert self.sizes == [3 * self.size, 3 * self.size + 2], self.sizes
        return self.instructions, len(self.calls), len(self.sizes), sum(self.sizes), self.stack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'armc', 'nm'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('engine', 'build', 'vector', 'instructions_68k', 'native_calls',
                  'heap_allocations', 'heap_bytes', 'stack_depth_bytes'))
    peer = multiply(7, G)
    vectors = [('full', N - 42, peer), ('padded', 119, peer),
               ('zero_x', 1, (0, pow(B, (P + 1) // 4, P)))]
    arm = Arm(args.armc, 'pxa255')
    for engine, filename, capacity in [('tls12', 'library.elf', 264),
                                       ('tls13', 'library-tls13.elf', 520),
                                       ('browser', 'library-browser.elf', 520)]:
        for build in ('baseline', 'candidate'):
            machine = Engine(getattr(args, build) / filename, args.nm, arm, capacity)
            fast = build == 'candidate'
            for name, scalar, base in vectors:
                out.writerow((engine, build, name, *machine.check(fast, scalar, base)))
            for options in ({'capacity': 31}, {'rng': False}, {'copy': True}, {'capacity': 80}):
                machine.check(fast, 119, peer, **options)
            if fast:
                machine.check(True, 119, peer, fail=True)


if __name__ == '__main__':
    main()
