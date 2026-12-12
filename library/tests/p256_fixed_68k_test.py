#!/usr/bin/env python3
"""Check the linked 68000 generator multiply and compare its execution traces."""
import argparse
import hashlib
import random
import struct
import subprocess
from pathlib import Path

import unicorn as uc
from unicorn import m68k_const as regs

from crypto_oracle_test import G, N, P, multiply

INTEGER = struct.Struct('>HH264H')  # TFM used, sign, and little-endian limbs


class M68k:
    STOP = 0x100000
    SCALAR = 0x101002
    POINT = 0x102002
    STACK = 0x120000

    def __init__(self, elf, nm):
        symbols = subprocess.check_output([str(nm), str(elf)], text=True)
        self.symbols = {}
        for line in symbols.splitlines():
            fields = line.split()
            if len(fields) == 3:
                self.symbols[fields[2]] = int(fields[0], 16)
        self.cpu = uc.Uc(uc.UC_ARCH_M68K, uc.UC_MODE_BIG_ENDIAN)
        self.cpu.ctl_set_cpu_model(regs.UC_CPU_M68K_M68000)

        image = elf.read_bytes()
        start = struct.unpack_from('>I', image, 28)[0]
        step, count = struct.unpack_from('>HH', image, 42)
        for i in range(count):
            kind, offset, address, _, size, memory, _, _ = struct.unpack_from(
                '>8I', image, start + i * step)
            if kind == 1:  # PT_LOAD
                self.cpu.mem_map(address, (memory + 4095) & ~4095)
                self.cpu.mem_write(address, image[offset:offset + size])
        self.cpu.mem_map(self.STOP, self.STACK - self.STOP + 4096)

    def field_input(self, address, value):
        limbs = [(value >> (16 * i)) & 0xffff for i in range(264)]
        used = (value.bit_length() + 15) // 16
        self.cpu.mem_write(address, INTEGER.pack(used, 0, *limbs))

    def field_output(self, address):
        used, sign, *limbs = INTEGER.unpack(self.cpu.mem_read(address, INTEGER.size))
        value = sum(limb << (16 * i) for i, limb in enumerate(limbs[:used]))
        assert sign == 0 and used == (value.bit_length() + 15) // 16
        assert not any(limbs[used:])
        return value

    def invoke(self, name, args, trace):
        cpu = self.cpu
        cpu.reg_write(regs.UC_M68K_REG_A7, self.STACK)
        frame = args if isinstance(args, bytes) else struct.pack(f'>{len(args)}I', *args)
        cpu.mem_write(self.STACK, struct.pack('>I', self.STOP) + frame)

        hooks = []
        instructions = 0
        accesses = 0
        digest = hashlib.sha256()
        if trace:
            def instruction(_, address, size, __):
                nonlocal instructions
                instructions += 1
                digest.update(struct.pack('>BIB', 0, address, size))

            def memory(_, access, address, size, value, __):
                nonlocal accesses
                accesses += 1
                digest.update(struct.pack('>BIB', access, address, size))

            # Flush decoded code so new hooks cover previously executed paths.
            cpu.ctl_flush_tb()
            hooks.append(cpu.hook_add(uc.UC_HOOK_CODE, instruction))
            hooks.append(cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory))
        try:
            cpu.emu_start(self.symbols[name], self.STOP, count=100_000_000)
            assert cpu.reg_read(regs.UC_M68K_REG_PC) == self.STOP
        finally:
            for hook in hooks:
                cpu.hook_del(hook)
            if hooks:
                cpu.ctl_flush_tb()

        status = cpu.reg_read(regs.UC_M68K_REG_D0) & 65535
        return status, (instructions, accesses, digest.hexdigest())

    def run(self, scalar, blind, trace=False):
        cpu = self.cpu
        self.field_input(self.SCALAR, scalar)
        cpu.mem_write(self.POINT - 2, b'OK' + b'\xa5' * (3 * INTEGER.size) + b'OK')
        z = self.POINT + 2 * INTEGER.size
        self.field_input(z, blind)  # Production passes the output Z as the blinding input.
        _, trace_result = self.invoke('PalmTlsP256MakePublic', (self.SCALAR, z, self.POINT), trace)
        assert self.field_output(self.SCALAR) == scalar
        assert self.field_output(z) == 1
        assert cpu.mem_read(self.POINT - 2, 2) == b'OK'
        assert cpu.mem_read(z + INTEGER.size, 2) == b'OK'
        coordinates = self.field_output(self.POINT), self.field_output(self.POINT + INTEGER.size)
        return coordinates, trace_result


def check_signed_comb(machine):
    # Reconstruct each table point from the signed integer coefficient
    # independently of the generator's iterative point additions.
    table = machine.symbols['kGeneratorComb']
    for row in range(64):
        coefficient = (1 << 222) + sum((1 if row >> i & 1 else -1) << (37 * i)
                                      for i in range(6))
        expected = bytearray()
        for coordinate in multiply(coefficient, G):
            value = (coordinate << 256) % P
            expected.extend(struct.pack('>16H', *[(value >> (16 * i)) & 0xffff for i in range(16)]))
        assert machine.cpu.mem_read(table + row * 64, 64) == expected, row


def check_blinded_windows(machine, scalar, blind):
    # At entry to each doubling, the preceding window is complete.
    # Check the projective scale as well as the affine result so that
    # losing the randomizer cannot go unnoticed in a known-answer test.
    address = machine.symbols['PointDouble']
    points = []

    def capture(cpu, pc, size, context):
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        point, = struct.unpack('>I', cpu.mem_read(sp + 4, 4))
        points.append(bytes(cpu.mem_read(point, 96)))

    machine.cpu.ctl_flush_tb()
    hook = machine.cpu.hook_add(uc.UC_HOOK_CODE, capture, begin=address, end=address)
    try:
        coordinates, _ = machine.run(scalar, blind)
    finally:
        machine.cpu.hook_del(hook)
        machine.cpu.ctl_flush_tb()
    assert coordinates == multiply(scalar, G)
    assert len(points) == 36
    odd = scalar if scalar & 1 else N - scalar
    inverse_r = pow(1 << 256, -1, P)
    coefficient = 0
    for index, point in enumerate(points):
        x, y, z = (sum(word << (16 * i) for i, word in enumerate(limbs)) * inverse_r % P
                   for limbs in struct.iter_unpack('>16H', point))
        assert z != 0
        if index == 0:
            assert z == blind
        # The high rows of all seven teeth have been processed.
        window = 36 - index
        coefficient *= 2
        for tooth in range(7):
            bit = 37 * tooth + window
            positive = bit == 258 or (odd >> (bit + 1)) & 1
            coefficient += (1 if positive else -1) << (37 * tooth)
        assert 0 < coefficient < N
        expected_x, expected_y = multiply(coefficient, G)
        assert x == expected_x * z**2 % P and y == expected_y * z**3 % P, index


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    args = parser.parse_args()
    m68k = M68k(args.elf, args.nm)
    check_signed_comb(m68k)
    rng = random.Random(68000)
    scalars = {1, 2, N - 2, N - 1, *(1 << bit for bit in range(256))}
    # Select every row with both signs in the final window, then
    # exercise the same selections with the even scalar n-K.
    for digit in range(128):
        odd = 1 + sum(1 << (1 + 37 * i) for i in range(7) if digit >> i & 1)
        scalars.update((odd, N - odd))
    scalars.update(rng.randrange(1, N) for _ in range(40))
    for index, scalar in enumerate(sorted(scalars)):
        blind = (1, P - 1, rng.randrange(1, P))[index % 3]
        coordinates, _ = m68k.run(scalar, blind)
        assert coordinates == multiply(scalar, G), f'mismatch for scalar {scalar:x}'
    print(f'{len(scalars)} linked 68000 fixed-base cases passed', flush=True)

    traces = []
    for scalar, blind in ((1, 1), (1 << 255, P - 1), (N - 1, 2),
                          (rng.randrange(1, N), rng.randrange(1, P))):
        check_blinded_windows(m68k, scalar, blind)
        coordinates, trace = m68k.run(scalar, blind, trace=True)
        assert coordinates == multiply(scalar, G)
        traces.append(trace)
    assert traces[0][0] > 0 and traces[0][1] > 0 and len(set(traces)) == 1, traces
    print(f'Four identical traces, {traces[0][0]} instructions and {traces[0][1]} data accesses')


if __name__ == '__main__':
    main()
