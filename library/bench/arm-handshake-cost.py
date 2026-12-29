#!/usr/bin/env python3
"""Count ARM instruction slots in selected production handshake commands.

Run with the tests/requirements-arm.txt environment. Inputs are extracted
armc0001.bin files. Counts include conditionally skipped instructions and
do not measure CPU cycles, PACE transitions, or wall-clock time.
"""
import argparse
import csv
import hashlib
import hmac
from pathlib import Path
import struct
import sys

import unicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests'))
from crypto_oracle_test import (Arm, G, LEFT, N, OUTPUT, RIGHT, SUCCESS,
                                integer, multiply, point, request)


def measure(image, cpu):
    arm = Arm(image, cpu)
    slots = 0
    samples = {}

    def count(machine, address, size, context):
        nonlocal slots
        slots += 1

    arm.machine.hook_add(unicorn.UC_HOOK_CODE, count)

    def run(name, data, output, skew=0):
        nonlocal slots
        expected = data.copy()
        expected[OUTPUT:OUTPUT+len(output)] = output
        slots = 0
        status = arm.invoke(data, skew)
        if status != SUCCESS or data != expected or not slots:
            raise ValueError(f'{image}: {name} failed its output check')
        samples[name] = slots

    # The same deterministic, public test input for each revision.
    seed = bytes(range(1, 41))
    data = request(21)
    data[LEFT:LEFT+40] = seed
    scalar = int.from_bytes(seed, 'big') % N
    run('p256_keygen', data, integer(scalar) + point(multiply(scalar, G)))

    peer = multiply(11, G)
    scalar = int.from_bytes(seed[:32], 'big')
    data = request(1)
    data[1] = 1
    data[LEFT:LEFT+32] = integer(scalar)
    data[RIGHT:RIGHT+64] = point(peer)
    run('p256_shared', data, point(multiply(scalar, peer)))

    iv = bytes.fromhex('6a09e667 bb67ae85 3c6ef372 a54ff53a '
                       '510e527f 9b05688c 1f83d9ab 5be0cd19')
    for skew in (0, 1):
        for blocks in (1, 8):
            msg = (bytes(range(256)) * 2)[:64*blocks-9]
            padded = msg + b'\x80' + (8*len(msg)).to_bytes(8, 'big')
            data = request(2)
            data[2] = blocks
            data[LEFT:LEFT+32] = iv
            data[RIGHT:RIGHT+len(padded)] = padded
            run(f'sha256_blocks{blocks}_skew{skew}', data, hashlib.sha256(msg).digest(), skew)

        data = request(15)
        key = msg = bytes(range(32))
        data[1], data[2] = len(key), len(msg)
        data[LEFT:LEFT+len(key)] = key
        data[RIGHT:RIGHT+len(msg)] = msg
        run(f'hmac_sha256_skew{skew}', data, hmac.digest(key, msg, 'sha256'), skew)

    for anchors in (1, 8, 32):
        data = request(29)
        start = arm.DATA + 0x10000
        struct.pack_into('>I9h', data, LEFT, start, 1, 2, 3, 15, 1, 126, 0, 20, 0)
        for i in range(anchors):
            pos = start + 80*i
            nxt = pos + 80 if i+1 < anchors else 0
            node = struct.pack('>I36s36sHH', nxt, b'\x17\r200101000000Z',
                               b'\x17\r440101000000Z', 15, 15)
            arm.machine.mem_write(pos, node)
        run(f'anchor_dates{anchors}', data, b'')
    return samples


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpu', choices=['ti925t', 'pxa255', 'pxa270'], default='pxa270')
    parser.add_argument('images', type=Path, nargs='+')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(['arm_image', 'cpu', 'command', 'instruction_slots'])
    for image in args.images:
        for name, value in measure(image, args.cpu).items():
            writer.writerow([image, args.cpu, name, value])
