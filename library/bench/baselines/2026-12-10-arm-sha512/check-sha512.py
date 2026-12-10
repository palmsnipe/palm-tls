#!/usr/bin/env python3
"""Check the native SHA-512 leaf's saved registers, stack wipe and digest."""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from crypto_oracle_test import Arm, Host, LEFT, RIGHT, SUCCESS, request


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
    return b''.join(data[i:i + 8][::-1] for i in range(0, len(data), 8))


def check_states(arm, host):
    # Compare all eight words with portable C, including non-IV chaining
    # states that cannot be specified through the public hashlib API.
    rng = random.Random(0x512)
    for blocks in range(1, 5):
        for pattern in [0, 255] + [None] * 62:
            data = request(14)
            data[2] = blocks
            for offset, length in ((LEFT, 64), (RIGHT, blocks * 128)):
                data[offset:offset + length] = bytes(
                    rng.getrandbits(8) if pattern is None else pattern for _ in range(length))
            expected = data.copy()
            assert host.invoke(expected) == SUCCESS
            for skew in range(4):
                actual = data.copy()
                assert arm.invoke(actual, skew) == SUCCESS
                assert actual == expected, (blocks, pattern, skew)


def check(arm, entry, constants):
    iv = native_words(bytes.fromhex(
        '6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b a54ff53a5f1d36f1 '
        '510e527fade682d1 9b05688c2b3e6c1f 1f83d9abfb41bd6b 5be0cd19137e2179'))
    rng = random.Random(0xc0de)
    machine, regs = arm.machine, arm.regs
    sp = arm.STACK + 0x10000 - 16
    guard = b'\xa5' * 16
    for length in range(496):
        message = bytes(rng.getrandbits(8) for _ in range(length))
        padded = (message + b'\x80' + bytes((111 - length) % 128) +
                  (length * 8).to_bytes(16, 'big'))
        expected = native_words(hashlib.sha512(message).digest())
        state = arm.DATA + 32
        payload = arm.DATA + 0x1000 + length % 4
        saved = [rng.getrandbits(32) for _ in range(8)]
        machine.mem_write(state - 16, guard + iv + guard)
        machine.mem_write(payload - 16, guard + padded + guard)
        # Guard the 64-byte working state, 128-byte schedule and saved registers.
        workspace = 64 + 128
        frame = workspace + 14 * 4
        machine.mem_write(sp - frame - 16, b'\xcc' * (frame + 32))
        for i, value in enumerate([state, payload, len(padded) // 128, constants, *saved]):
            machine.reg_write(regs.UC_ARM_REG_R0 + i, value)
        machine.reg_write(regs.UC_ARM_REG_SP, sp)
        machine.reg_write(regs.UC_ARM_REG_LR, arm.STOP)
        machine.emu_start(entry, arm.STOP, count=50000)
        assert machine.reg_read(regs.UC_ARM_REG_PC) == arm.STOP
        assert machine.reg_read(regs.UC_ARM_REG_SP) == sp
        assert all(machine.reg_read(regs.UC_ARM_REG_R4 + i) == saved[i] for i in range(8))
        assert machine.mem_read(sp - frame - 16, 16) == machine.mem_read(sp, 16) == b'\xcc' * 16
        assert machine.mem_read(sp - frame, workspace) == bytes(workspace), ('wipe', length)
        assert machine.mem_read(state - 16, 96) == guard + expected + guard, length
        assert machine.mem_read(payload - 16, len(padded) + 32) == guard + padded + guard, length


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('object_file', type=Path)
    parser.add_argument('host_library', type=Path)
    parser.add_argument('--objcopy', default='arm-none-eabi-objcopy')
    args = parser.parse_args()
    if not __debug__:
        parser.error('these checks require Python assertions')
    image = args.image.read_bytes()
    entry = locate(image, args, '.text.Sha512BlocksArm')
    constants = locate(image, args, '.rodata.Sha512Blocks.constants')
    host = Host(args.host_library)
    for cpu in ('ti925t', 'pxa255', 'pxa270'):
        arm = Arm(args.image, cpu)
        check(arm, entry, constants)
        check_states(arm, host)
        print(f'{cpu} passed 496 SHA-512 lengths and 1,024 raw transform comparisons')


if __name__ == '__main__':
    main()
