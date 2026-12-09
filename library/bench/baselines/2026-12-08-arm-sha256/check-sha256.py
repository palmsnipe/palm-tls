#!/usr/bin/env python3
"""Check the native SHA-256 leaf's saved registers, stack wipe and digest."""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from crypto_oracle_test import Arm


def locate(image, args, section):
    # Neither section needs relocations. Match all bytes against the PRC image.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'section.bin'
        subprocess.run([args.objcopy, '-O', 'binary', '-j', section,
                        args.object_file, path], check=True)
        data = path.read_bytes()
    if not data or image.count(data) != 1:
        raise ValueError(f'cannot uniquely locate {section} in the ARMlet')
    return Arm.CODE + image.index(data)


def native_words(data):
    return b''.join(data[i:i + 4][::-1] for i in range(0, len(data), 4))


def check(arm, entry, constants):
    iv = native_words(bytes.fromhex('6a09e667 bb67ae85 3c6ef372 a54ff53a '
                                    '510e527f 9b05688c 1f83d9ab 5be0cd19'))
    rng = random.Random(0xc0de)
    machine, regs = arm.machine, arm.regs
    sp = arm.STACK + 0x10000 - 16
    guard = b'\xa5' * 16
    for length in range(504):
        message = bytes(rng.getrandbits(8) for _ in range(length))
        padded = (message + b'\x80' + bytes((55 - length) % 64) +
                  (length * 8).to_bytes(8, 'big'))
        expected = native_words(hashlib.sha256(message).digest())
        state = arm.DATA + 32
        payload = arm.DATA + 0x1000 + length % 4
        saved = [rng.getrandbits(32) for _ in range(8)]
        machine.mem_write(state - 16, guard + iv + guard)
        machine.mem_write(payload - 16, guard + padded + guard)
        # A 64-byte schedule and 14 saved registers sit between two guards.
        machine.mem_write(sp - 136, b'\xcc' * 152)
        for i, value in enumerate([state, payload, len(padded) // 64, constants, *saved]):
            machine.reg_write(regs.UC_ARM_REG_R0 + i, value)
        machine.reg_write(regs.UC_ARM_REG_SP, sp)
        machine.reg_write(regs.UC_ARM_REG_LR, arm.STOP)
        machine.emu_start(entry, arm.STOP, count=50000)
        assert machine.reg_read(regs.UC_ARM_REG_PC) == arm.STOP
        assert machine.reg_read(regs.UC_ARM_REG_SP) == sp
        assert all(machine.reg_read(regs.UC_ARM_REG_R4 + i) == saved[i] for i in range(8))
        assert machine.mem_read(sp - 136, 16) == machine.mem_read(sp, 16) == b'\xcc' * 16
        assert machine.mem_read(sp - 120, 64) == bytes(64), ('schedule wipe', length)
        assert machine.mem_read(state - 16, 64) == guard + expected + guard, length
        assert machine.mem_read(payload - 16, len(padded) + 32) == guard + padded + guard, length


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('object_file', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('these checks require Python assertions')
    image = args.image.read_bytes()
    entry = locate(image, args, '.text.Sha256BlocksArm')
    constants = locate(image, args, '.rodata.Sha256Blocks.constants')
    for cpu in ('ti925t', 'pxa255', 'pxa270'):
        check(Arm(args.image, cpu), entry, constants)
        print(f'{cpu} passed all 504 SHA-256 message lengths')


if __name__ == '__main__':
    main()
