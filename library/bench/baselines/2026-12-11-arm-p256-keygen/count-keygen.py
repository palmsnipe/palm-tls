#!/usr/bin/env python3
"""Measure the linked Palm P-256 key generator with deterministic RNG draws."""
import argparse
import csv
import runpy
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import m68k_const as regs

# Share the ECDH probe's linked 68K setup, Palm traps and bounded heap.
library = next(p for p in Path(__file__).resolve().parents
               if (p / 'tests/crypto_oracle_test.py').is_file())
agreement = library / 'bench/baselines/2026-12-10-arm-agreement/count-agreement.py'
Engine = runpy.run_path(str(agreement))['Engine']
from crypto_oracle_test import (
    ERROR,
    LEFT,
    OUTPUT,
    REQUEST_SIZE,
    RIGHT,
    SUCCESS,
    Arm,
    G,
    N,
    integer,
    multiply,
    point,
)

RNG_FAILURE_E, MP_ZERO_E = -199, -121
FULL = int.from_bytes(bytes(range(40, 0, -1)), 'big')


class Keygen(Engine):
    RNG = 0x105100

    def __init__(self, elf, nm, image, capacity, cpu, fast):
        super().__init__(elf, nm, Arm(image, cpu), capacity)
        self.fast = fast
        self.disable = False
        self.bridge = self.symbols.get('PalmTlsArmletP256KeyGen')
        self.restore = None
        self.live = {}
        self.reset()
        # Replace the RNG only. Keep all key-generation code linked.
        rng = self.symbols['wc_RNG_GenerateBlock']
        self.cpu.mem_write(rng, b'\x4e\x75')  # RTS
        self.cpu.hook_add(uc.UC_HOOK_CODE, self.random_bytes, begin=rng, end=rng)
        self.arm.machine.hook_add(uc.UC_HOOK_CODE, self.arm_step)

    def reset(self):
        self.stack = self.instructions = self.native = self.peak = self.draws = 0
        self.calls, self.sizes = [], []
        self.bridge_seen = False

    def step(self, cpu, address, size, data):
        super().step(cpu, address, size, data)
        if address == self.bridge:
            assert not self.bridge_seen
            self.bridge_seen = True
            sp = cpu.reg_read(regs.UC_M68K_REG_A7)
            self.restore, = struct.unpack('>I', cpu.mem_read(sp, 4))
            if self.disable:
                cpu.mem_write(self.symbols['gArmletEnabled'], b'\0')
        elif address == self.restore:
            if self.disable:
                # Re-enable the older ARM operations for the fallback only.
                cpu.mem_write(self.symbols['gArmletEnabled'], b'\1')
            else:
                # Check before any fallback can reuse the request buffer.
                assert cpu.mem_read(self.REQUEST + LEFT, 40) == bytes(40)
                assert cpu.mem_read(self.REQUEST + OUTPUT, 96) == bytes(96)
            self.restore = None

    def arm_step(self, cpu, address, size, data):
        self.native += 1

    def random_bytes(self, cpu, address, size, data):
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        rng, output, length = struct.unpack('>III', cpu.mem_read(sp + 4, 12))
        assert rng == self.RNG and length == 40
        self.draws += 1
        assert self.draws == 1
        self.sample = output
        cpu.mem_write(output, self.draw)
        cpu.reg_write(regs.UC_M68K_REG_D0, (RNG_FAILURE_E if self.rng_error else 0) & 0xffffffff)

    def allocate(self, *args):
        location = self.top
        super().allocate(*args)
        self.live[location] = self.sizes[-1]
        self.peak = max(self.peak, sum(self.live.values()))

    def release(self, *args):
        pointer = self.stack_argument()
        if pointer:
            del self.live[pointer]
        super().release(*args)

    def trap(self, cpu, number, data):
        pc = cpu.reg_read(regs.UC_M68K_REG_PC)
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        trap, selector = struct.unpack('>HH', cpu.mem_read(pc, 4))
        assert number == 47 and trap == 0x4e4f
        a, b, c = struct.unpack('>III', cpu.mem_read(sp, 12))
        if selector == 0xa027:  # MemSet can exceed 4 KiB here.
            assert b <= 6 * self.size + 32
            cpu.mem_write(a, bytes([c >> 24]) * b)
            status = 0
        elif selector == 0xa45a:  # PceNativeCall
            assert (a, b) == (self.arm.CODE, self.REQUEST)
            request = cpu.mem_read(b, REQUEST_SIZE)
            command = request[3]
            self.calls.append((command, request[1]))
            if command == 21:
                assert request[:4] == bytes((1, 0, 0, 21))
                assert request[LEFT:LEFT + 40] == self.draw
            elif command == 1:
                assert request[LEFT:LEFT + 32] == integer(self.scalar)
                assert request[RIGHT:RIGHT + 64] == point(G)
            status = self.arm.invoke(request)
            if command == 21:
                if self.scalar:
                    assert status == SUCCESS
                    assert request[OUTPUT:OUTPUT + 96] == integer(self.scalar) + point(self.public)
                else:
                    assert status == ERROR
                if self.fail:
                    status = ERROR
                    request[OUTPUT:OUTPUT + 96] = b'\xa5' * 96
            else:
                assert status == SUCCESS
            cpu.mem_write(b, bytes(request))
        else:
            return super().trap(cpu, number, data)
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def number(self, address):
        raw = self.cpu.mem_read(address, self.size)
        used, sign = struct.unpack_from('>HH', raw)
        assert not sign and used <= 16
        limbs = struct.unpack_from(f'>{used}H', raw, 4)
        assert (not used or limbs[-1]) and not any(raw[4 + 2 * used:])
        return sum(limb << (i * 16) for i, limb in enumerate(limbs))

    def check(self, entropy, fail=False, rng_error=False, disable=False):
        cpu, key = self.cpu, self.KEY
        # Palm ecc_key contains three inline TFM coordinates, a point flag,
        # the private integer and the RNG pointer. Initialize outside the count.
        length = 24 + 4 * self.size
        private = key + 20 + 3 * self.size
        cpu.mem_write(key - 2, b'OK' + b'\xa5' * length + b'OK')
        assert self.invoke('wc_ecc_init', (key,), False)[0] == 0
        cpu.mem_write(self.REQUEST - 2, b'OK' + b'\xa5' * REQUEST_SIZE + b'OK')
        self.draw = entropy.to_bytes(40, 'big')
        self.scalar = entropy % N
        self.public = multiply(self.scalar, G) if self.scalar else None
        self.fail, self.rng_error, self.disable = fail, rng_error, disable
        error = RNG_FAILURE_E if rng_error else 0 if self.scalar else MP_ZERO_E
        if error:
            self.load_number(private, N - 1)  # A failed re-key must clear k.
        self.reset()
        frame = struct.pack('>IHIH', self.RNG, 32, key, 7)  # ECC_SECP256R1
        status, _ = self.invoke('wc_ecc_make_key_ex', frame, False)
        assert status == error & 65535, (status, error)
        assert cpu.reg_read(regs.UC_M68K_REG_A7) == self.STACK + 4
        assert not self.allocations and not self.live and self.draws == 1
        for start, count in ((key, length), (self.REQUEST, REQUEST_SIZE)):
            assert cpu.mem_read(start - 2, 2) == cpu.mem_read(start + count, 2) == b'OK'
        if self.fast:
            assert cpu.mem_read(self.sample, 40) == bytes(40)
        assert self.bridge_seen == (self.fast and not rng_error) and self.restore is None
        calls = [(21, 0)] if self.fast and not rng_error and not disable else []
        if not error and (not self.fast or fail or disable):
            calls.extend([(1, 0), (5, 0)])
        assert self.calls == calls, self.calls
        if error:
            assert cpu.mem_read(private, self.size) == bytes(self.size)
            return
        assert struct.unpack('>HHHIII', cpu.mem_read(key, 18)) == (
            2, 0, 0, 0, self.symbols['ecc_sets'], 0)
        assert self.number(private) == self.scalar
        assert tuple(self.number(key + 18 + i * self.size) for i in range(3)) == (*self.public, 1)
        if self.fast and not (fail or disable):
            assert not self.sizes
            assert cpu.mem_read(self.REQUEST + LEFT, 40) == bytes(40)
            assert cpu.mem_read(self.REQUEST + OUTPUT, 96) == bytes(96)
        return (self.instructions, self.native, len(self.calls), len(self.sizes),
                sum(self.sizes), self.peak, self.stack)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'nm'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--cpu', choices=['pxa255', 'pxa270'], default='pxa255')
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('engine', 'build', 'vector', 'instructions_68k', 'instructions_arm',
                  'native_calls', 'heap_allocations', 'heap_bytes', 'peak_heap_bytes',
                  'stack_depth_bytes'))
    vectors = [('full', FULL), ('leading_x', 379), ('leading_y', 43), ('maximum', N - 1)]
    for engine, filename, capacity in [('tls12', 'library.elf', 264),
                                       ('tls13', 'library-tls13.elf', 520),
                                       ('browser', 'library-browser.elf', 520)]:
        for build in ('baseline', 'candidate'):
            folder = getattr(args, build)
            machine = Keygen(folder / filename, args.nm, folder / 'armc0001.bin',
                             capacity, args.cpu, build == 'candidate')
            for name, entropy in vectors:
                out.writerow((engine, build, name, *machine.check(entropy)))
            for entropy in (0, N, N << 64):
                machine.check(entropy)
            machine.check(FULL, rng_error=True)
            if build == 'candidate':
                out.writerow((engine, build, 'fallback', *machine.check(FULL, fail=True)))
                machine.check(FULL, disable=True)


if __name__ == '__main__':
    main()
