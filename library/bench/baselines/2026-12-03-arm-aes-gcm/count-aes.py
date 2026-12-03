#!/usr/bin/env python3
"""Measure checked ARMlet AES-GCM records. Use --stack for a separate stack probe."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

import unicorn

TESTS = Path(__file__).resolve().parents[3] / 'tests'
sys.path.insert(0, str(TESTS))
from crypto_oracle_test import Arm, LEFT, OUTPUT, RIGHT, SUCCESS, request


def vectors(stack):
    lengths = [(aad, 513) for aad in (0, 13, 516)] if stack else [
        (13, size) for size in (16, 512, 4096, 16384)]
    inputs = []
    for key_size in (16, 32):
        for aad_length, size in lengths:
            inputs.append(dict(key=bytes(range(key_size)).hex(), nonce=bytes(range(12)).hex(),
                               aad=bytes(i % 256 for i in range(aad_length)).hex(),
                               plaintext=bytes(i % 256 for i in range(size)).hex()))
    return json.loads(subprocess.check_output(['node', str(TESTS / 'aes_oracle.mjs')],
                                              input=json.dumps(inputs).encode()))


def record(invoke, vector, decrypt):
    key, nonce, aad = (bytes.fromhex(vector[k]) for k in ('key', 'nonce', 'aad'))
    data = request(3)
    data[1] = len(key)
    data[LEFT:LEFT + 4] = bytes([0, len(aad) >> 8, len(aad) & 255, decrypt])
    data[LEFT + 4:LEFT + 4 + len(key)] = key
    data[RIGHT:RIGHT + len(nonce + aad)] = nonce + aad
    samples = [invoke(data)]
    source = bytes.fromhex(vector['ciphertext' if decrypt else 'plaintext'])
    output = bytearray()
    for offset in range(0, len(source), 512):
        chunk = source[offset:offset + 512]
        data[LEFT:LEFT + 3] = bytes([1, len(chunk) >> 8, len(chunk) & 255])
        data[RIGHT:RIGHT + len(chunk)] = chunk
        samples.append(invoke(data))
        output.extend(data[OUTPUT:OUTPUT + len(chunk)])
    data[LEFT:LEFT + 3] = bytes([2, 0, 0])
    samples.append(invoke(data))
    if output.hex() != vector['plaintext' if decrypt else 'ciphertext'] or (
            data[OUTPUT:OUTPUT + 16].hex() != vector['tag']):
        raise ValueError('AES-GCM output or tag differs from OpenSSL')
    return samples


def measure(image, cpu, cases, stack, writer):
    arm = Arm(image, cpu)
    observed = reserved = 0
    if stack:
        entry_sp = arm.STACK + 0x10000  # Set by Arm.invoke at every native entry.

        def touch(machine, kind, address, size, value, user_data):
            nonlocal observed
            observed = max(observed, entry_sp - address)

        def check_sp(machine, address, size, user_data):
            nonlocal reserved
            reserved = max(reserved, entry_sp - machine.reg_read(arm.regs.UC_ARM_REG_SP))

        arm.machine.hook_add(unicorn.UC_HOOK_CODE, check_sp)
        arm.machine.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, touch,
                             begin=arm.STACK, end=entry_sp - 1)
    else:
        def count(machine, address, size, user_data):
            nonlocal observed
            observed += size // 4  # Each translated ARM-state instruction occupies four bytes.

        arm.machine.hook_add(unicorn.UC_HOOK_BLOCK, count)
    arm.machine.ctl_remove_cache(arm.CODE, arm.CODE + 0x10000)

    for skew in range(4):
        def invoke(data):
            nonlocal observed, reserved
            observed = reserved = 0
            if arm.invoke(data, skew) != SUCCESS or observed == 0:
                raise ValueError(f'{image}: {cpu} failed command {data[LEFT]} at offset {skew}')
            return (observed, reserved) if stack else observed

        for vector in cases:
            for decrypt in (False, True):
                samples = record(invoke, vector, decrypt)
                row = (image.name, cpu, len(vector['key']) * 4, 'decrypt' if decrypt else 'encrypt',
                       len(vector['aad']) // 2, len(vector['plaintext']) // 2, skew)
                if stack:
                    touched, reserved_samples = zip(*samples)
                    writer.writerow((*row, touched[0], max(touched[1:-1]), touched[-1], max(touched),
                                     reserved_samples[0], max(reserved_samples[1:-1]),
                                     reserved_samples[-1], max(reserved_samples)))
                else:
                    writer.writerow((*row, sum(samples)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stack', action='store_true',
                        help='measure bytes touched and reserved for START, UPDATE and FINAL')
    parser.add_argument('images', type=Path, nargs='+')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    if args.stack:
        fields = tuple(f'{phase}_{metric}_bytes' for metric in ('touched', 'reserved')
                       for phase in ('start', 'update', 'final', 'peak'))
    else:
        fields = ('arm_instructions',)
    writer.writerow(('image', 'cpu', 'key_bits', 'direction', 'aad_bytes', 'record_bytes',
                     'request_offset', *fields))
    cases = vectors(args.stack)
    for image in args.images:
        for cpu in ('pxa255', 'pxa270'):
            measure(image, cpu, cases, args.stack, writer)


if __name__ == '__main__':
    main()
