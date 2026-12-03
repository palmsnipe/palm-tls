#!/usr/bin/env python3
"""Count complete ARMlet ChaCha20-Poly1305 seals and check the ciphertext and tag."""
import argparse
import csv
import json
from pathlib import Path
import struct
import subprocess
import sys

import unicorn

TESTS = Path(__file__).resolve().parents[3] / 'tests'
sys.path.insert(0, str(TESTS))
from crypto_oracle_test import Arm, LEFT, SUCCESS, request


def measure(image, cpu, vectors, writer):
    arm = Arm(image, cpu)
    instructions = 0

    def count(machine, address, size, user_data):
        nonlocal instructions
        instructions += size // 4  # ARM-state instruction slots per basic block

    arm.machine.hook_add(unicorn.UC_HOOK_BLOCK, count)
    arm.machine.ctl_remove_cache(arm.CODE, arm.CODE + 0x10000)
    for vector in vectors:
        key, nonce, aad, plaintext = (bytes.fromhex(vector[k])
                                       for k in ('key', 'nonce', 'aad', 'plaintext'))
        state = b'expand 32-byte k' + key + bytes(4) + nonce
        for skew in (0, 1):
            data = request(9)
            src, dst, header = (arm.DATA + offset + skew for offset in (0x2000, 0x7000, 0xc000))
            struct.pack_into('>16I', data, LEFT + 4, *struct.unpack('<16I', state))
            struct.pack_into('>5I', data, LEFT + 68, src, dst, len(plaintext), header, len(aad))
            arm.machine.mem_write(src, plaintext)
            arm.machine.mem_write(header, aad)
            instructions = 0
            status = arm.invoke(data, skew)
            ciphertext = arm.machine.mem_read(dst, len(plaintext)).hex()
            tag = data[LEFT + 88:LEFT + 104].hex()
            if status != SUCCESS or ciphertext != vector['ciphertext'] or tag != vector['tag']:
                raise ValueError(f'{image} failed {cpu} seal at length {len(plaintext)}, skew {skew}')
            writer.writerow((image.name, cpu, len(plaintext), skew, instructions))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('images', type=Path, nargs='+')
    args = parser.parse_args()
    inputs = [dict(key=bytes(range(32)).hex(), nonce=bytes(range(12)).hex(),
                   aad=bytes(range(13)).hex(), plaintext=(bytes(range(256)) * 64)[:size].hex())
              for size in (16, 512, 4096, 16384)]
    vectors = json.loads(subprocess.check_output(['node', str(TESTS / 'chacha_oracle.mjs')],
                                                 input=json.dumps(inputs).encode()))
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('image', 'cpu', 'bytes', 'alignment_offset', 'arm_instructions'))
    for image in args.images:
        for cpu in ('pxa255', 'pxa270'):
            measure(image, cpu, vectors, writer)


if __name__ == '__main__':
    main()
