#!/usr/bin/env python3
"""Count Palm memory traps and native calls in linked TLS 1.3 operations."""
import argparse
import importlib.util
from pathlib import Path
import struct

from unicorn import m68k_const as regs

base = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'transcript', base / '2026-12-11-arm-transcript/count-handshake.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class Handshake(probe.Handshake):
    def reset(self, mode):
        super().reset(mode)
        self.memory_calls = 0

    def trap(self, cpu, number, data):
        pc = cpu.reg_read(regs.UC_M68K_REG_PC)
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        trap, selector = struct.unpack('>HH', cpu.mem_read(pc, 4))
        if selector in (0xa026, 0xa027):
            self.memory_calls += 1
        if selector != 0xa45a:
            return super().trap(cpu, number, data)

        entry, address = struct.unpack('>II', cpu.mem_read(sp, 8))
        header = cpu.mem_read(address, 4)
        if header[3] != 30:
            return super().trap(cpu, number, data)
        assert number == 47 and trap == 0x4e4f and entry == self.arm.CODE
        assert self.mode != 'disabled' and header[0] == 1
        status = probe.ERROR
        # The 68K and ARM emulators have separate address spaces.
        # Mirror the two buffers with their actual alignment.
        size, count = header[1:3]
        assert size in (32, 64) and 0 < count <= 256 // size
        self.calls[2 if size == 32 else 14] += 1
        if self.mode != 'failed':
            state, source = struct.unpack('>II', cpu.mem_read(address + 4, 8))
            state_arm = self.arm.DATA + 0x2000 + state % 4
            source_arm = self.arm.DATA + 0x2100 + source % 4
            length = size * 2 * count
            self.arm.machine.mem_write(state_arm, bytes(cpu.mem_read(state, size)))
            self.arm.machine.mem_write(source_arm, bytes(cpu.mem_read(source, length)))
            desc = header + struct.pack('>II', state_arm, source_arm)
            status = self.arm.invoke(desc)
            assert status == probe.SUCCESS
            cpu.mem_write(state, bytes(self.arm.machine.mem_read(state_arm, size)))
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def prepare(self, bits, transcript):
        super().prepare(bits, transcript)
        self.setup = dict(setup_memory_calls=self.memory_calls, setup_native_calls=sum(self.calls.values()))

    def measure(self, *args, **kwargs):
        result = super().measure(*args, **kwargs)
        return dict(result, memory_calls=self.memory_calls, **self.setup)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ('baseline', 'candidate', 'nm'):
        parser.add_argument(argument, type=Path)
    if not __debug__:
        parser.error('keep assertions enabled')
    probe.Handshake = Handshake
    probe.compare(parser.parse_args())
