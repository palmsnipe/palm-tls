#!/usr/bin/env python3
"""Check non-P-256 keygen on three linked ARM-profile Palm engines."""

import argparse
import csv
import hashlib
import struct
import sys
from collections import Counter
from pathlib import Path

import unicorn as uc
from unicorn import m68k_const as regs

library = next(
    p for p in Path(__file__).resolve().parents if (p / 'tests/crypto_oracle_test.py').is_file()
)
sys.path.insert(0, str(library / 'tests'))
from crypto_oracle_test import ERROR, REQUEST_SIZE, Arm
from p256_variable_68k_test import Agreement

P = 2**384 - 2**128 - 2**96 + 2**32 - 1
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
G = (
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
)
DRAW = bytes(range(56, 0, -1))


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u and (y + v) % P == 0:
        return None
    s = (3 * x * x - 3) * pow(2 * y, -1, P) if a == b else (v - y) * pow(u - x, -1, P)
    r = (s * s - x - u) % P
    return r, (s * (x - r) - y) % P


def public(k):
    result = None
    for bit in bin(k)[2:]:
        result = add(result, result)
        if bit == '1':
            result = add(result, G)
    return result


class P384(Agreement):
    KEY, RNG, REQUEST = 0x103002, 0x105100, 0x106800
    STACK = 0x150000

    def __init__(self, elf, nm, image, capacity, cpu):
        super().__init__(elf, nm)
        self.arm = Arm(image, cpu)
        self.size = capacity * 2 + 4
        self.cpu.mem_write(self.symbols['gArmletEnabled'], b'\1')
        self.cpu.mem_write(self.symbols['gArmletEntryP'], struct.pack('>I', self.arm.CODE))
        self.cpu.mem_write(self.symbols['gRequestP'], struct.pack('>I', self.REQUEST))
        self.cpu.hook_add(uc.UC_HOOK_INTR, self.trap)
        rng = self.symbols['wc_RNG_GenerateBlock']
        self.cpu.mem_write(rng, b'\x4e\x75')
        self.cpu.hook_add(uc.UC_HOOK_CODE, self.random_bytes, begin=rng, end=rng)
        self.live = {}

    def allocate(self, cpu, address, size, data):
        n = self.stack_argument()
        ptr = self.HEAP
        for start, length in sorted(self.live.items()):
            if ptr + n <= start:
                break
            ptr = start + length
        assert n > 0 and ptr + n <= self.STACK - 0x10000 and ptr not in self.live
        self.live[ptr] = (n + 1) & ~1
        for reg in (regs.UC_M68K_REG_D0, regs.UC_M68K_REG_A0):
            cpu.reg_write(reg, ptr)

    def release(self, cpu, address, size, data):
        ptr = self.stack_argument()
        if ptr:
            del self.live[ptr]

    def random_bytes(self, cpu, address, size, data):
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        rng, output, n = struct.unpack('>III', cpu.mem_read(sp + 4, 12))
        assert rng == self.RNG and n == 56, (rng, n)
        self.draws += 1
        assert self.draws <= 8
        draw = self.sample if self.draws == 1 else (self.draws + 3).to_bytes(n, 'big')
        cpu.mem_write(output, draw)
        cpu.reg_write(regs.UC_M68K_REG_D0, (-199 & 0xFFFFFFFF) if self.failed else 0)

    def trap(self, cpu, number, data):
        pc = cpu.reg_read(regs.UC_M68K_REG_PC)
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        trap, selector = struct.unpack('>HH', cpu.mem_read(pc, 4))
        assert number == 47 and trap == 0x4E4F, (number, hex(pc), hex(trap))
        a, b, c = struct.unpack('>III', cpu.mem_read(sp, 12))
        status = 0
        if selector == 0xA027:
            assert b <= 65536
            cpu.mem_write(a, bytes([c >> 24]) * b)
        elif selector == 0xA026:
            assert c <= 65536
            cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
        elif selector == 0xA45A:
            assert (a, b) == (self.arm.CODE, self.REQUEST)
            request = cpu.mem_read(b, REQUEST_SIZE)
            self.calls[request[3]] += 1
            assert request[3] == 0, request[:4]
            status = self.arm.invoke(request)
            assert status != ERROR
            cpu.mem_write(b, bytes(request))
        else:
            raise AssertionError(hex(selector))
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def number(self, addr):
        raw = self.cpu.mem_read(addr, self.size)
        used, sign = struct.unpack_from('>HH', raw)
        assert used <= 24 and not sign
        limbs = struct.unpack_from(f'>{used}H', raw, 4)
        return sum(v << (16 * i) for i, v in enumerate(limbs))

    def check(self, sample, failed=False):
        self.sample, self.failed = sample, failed
        self.calls, self.draws = Counter(), 0
        cpu, key = self.cpu, self.KEY
        length = 24 + 4 * self.size
        cpu.mem_write(key - 2, b'OK' + b'\xa5' * length + b'OK')
        assert self.invoke('wc_ecc_init', (key,), False)[0] == 0
        frame = struct.pack('>IIHIH', self.STOP, self.RNG, 48, key, 15)
        cpu.reg_write(regs.UC_M68K_REG_A7, self.STACK)
        cpu.mem_write(self.STACK, frame)
        cpu.emu_start(self.symbols['wc_ecc_make_key_ex'], self.STOP, timeout=60_000_000)
        assert cpu.reg_read(regs.UC_M68K_REG_PC) == self.STOP
        assert cpu.reg_read(regs.UC_M68K_REG_A7) == self.STACK + 4 and not self.live
        assert cpu.mem_read(key - 2, 2) == cpu.mem_read(key + length, 2) == b'OK'
        status = cpu.reg_read(regs.UC_M68K_REG_D0) & 0xFFFF
        status = status - 65536 if status & 0x8000 else status
        digest = ''
        if status == 0:
            k = int.from_bytes(self.sample, 'big') % N
            assert self.number(key + 20 + 3 * self.size) == k
            xyz = tuple(self.number(key + 18 + i * self.size) for i in range(3))
            assert xyz == (*public(k), 1)
            digest = hashlib.sha256(b''.join(c.to_bytes(48, 'big') for c in xyz[:2])).hexdigest()
        return status, self.draws, self.calls[0], self.calls[21], digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'nm'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--cpu', choices=['pxa255', 'pxa270'], default='pxa255')
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(
        (
            'engine',
            'build',
            'case',
            'status',
            'draws_56B',
            'mul_calls',
            'keygen21_calls',
            'xy_sha256',
        )
    )
    for engine, filename, capacity in [
        ('tls12', 'library.elf', 264),
        ('tls13', 'library-tls13.elf', 520),
        ('browser', 'library-browser.elf', 520),
    ]:
        results = {}
        for build in ('baseline', 'candidate'):
            d = getattr(args, build)
            m = P384(d / filename, args.nm, d / 'armc0001.bin', capacity, args.cpu)
            for name, sample in [('rng_failure', DRAW), ('zero', bytes(56)), ('full', DRAW)]:
                result = m.check(sample, name == 'rng_failure')
                # The smaller TLS 1.2 engine has no P-384 support.
                expected = (
                    -172
                    if engine == 'tls12'
                    else {'rng_failure': -199, 'zero': -121, 'full': 0}[name]
                )
                assert result[0] == expected and result[3] == 0
                out.writerow((engine, build, name, *result))
                sys.stdout.flush()
                if build == 'baseline':
                    results[name] = result
                else:
                    assert results[name] == result


if __name__ == '__main__':
    main()
