#!/usr/bin/env python3
"""Compare checked SHA-256 and HMAC-SHA256 ARMlet requests on both XScale models."""
import argparse
import csv
import hashlib
import hmac
import importlib.util
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import LEFT, OUTPUT, RIGHT, SUCCESS, request

# Use the same Unicorn instruction, stack memory and SP hooks as the AES probes.
spec = importlib.util.spec_from_file_location('meter', HERE.parent / '2026-12-03-arm-aes-cache/count-records.py')
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)

IV = bytes.fromhex('6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19')


def hmac_sizes(exhaustive):
    if exhaustive:
        return product(range(65), range(120))
    # Sweep each length separately, then cross the oracle keys with message
    # sizes around the two-block padding threshold and the input limits.
    sizes = {(length, 55) for length in range(65)}
    sizes.update((32, length) for length in range(120))
    sizes.update(product((0, 1, 20, 32, 63, 64), (0, 1, 8, 32, 54, 55, 56, 57, 63, 64, 65, 118, 119)))
    return sorted(sizes)


def cases(exhaustive):
    payload = bytes((i * 73 + 41) % 256 for i in range(512))
    for blocks in range(1, 9):
        # Exercise both ways of ending a message. With 56 bytes left, the
        # marker and bit length need an additional block. With 55 they fit.
        length = 64 * (blocks - 2) + 56 if blocks % 2 == 0 else 64 * (blocks - 1) + 55
        message = b'abc' if blocks == 1 else payload[:length]
        padded = message + b'\x80' + bytes((55 - len(message)) % 64) + (8 * len(message)).to_bytes(8, 'big')
        if len(padded) != blocks * 64:
            raise ValueError('SHA-256 padding length mismatch')
        data = request(2)
        data[2] = blocks
        data[LEFT:LEFT + 32] = IV
        data[RIGHT:RIGHT + len(padded)] = padded
        yield ('sha256', blocks, '', len(message)), data, hashlib.sha256(message).digest()

    key_bytes = bytes((i * 17 + 91) % 256 for i in range(64))
    for key_length, length in hmac_sizes(exhaustive):
        key, message = key_bytes[:key_length], payload[:length]
        data = request(15)
        data[1], data[2] = key_length, length
        data[LEFT:LEFT + key_length] = key
        data[RIGHT:RIGHT + length] = message
        # Count the complete HMAC, including both key pads and the outer digest.
        blocks = 4 if length <= 55 else 5
        yield ('hmac_sha256', blocks, key_length, length), data, hmac.digest(key, message, 'sha256')


def measure(probe, skew, label, template, expected):
    data = template.copy()
    data[OUTPUT:] = b'\xa5' * (len(data) - OUTPUT)
    probe.instructions = probe.touched = probe.reserved = 0
    status = probe.arm.invoke(data, skew)
    if (status != SUCCESS or data[:OUTPUT] != template[:OUTPUT] or
            data[OUTPUT:OUTPUT + 32] != expected or
            data[OUTPUT + 32:] != b'\xa5' * (len(data) - OUTPUT - 32)):
        raise ValueError(f'{label} failed at request offset {skew}')
    metrics = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    if min(metrics) <= 0:
        raise ValueError('empty native trace')
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--stack', action='store_true', help='measure stack memory and SP depth')
    parser.add_argument('--all-hmac', action='store_true', help='cross all 65 key and 120 message lengths')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'operation', 'blocks', 'key_bytes', 'message_bytes', 'request_offset',
                     *(f'{image}_{m}' for image in ('baseline', 'candidate') for m in metrics)))
    for cpu in ('pxa255', 'pxa270'):
        baseline = meter.Probe(args.baseline, cpu, args.stack)
        candidate = meter.Probe(args.candidate, cpu, args.stack)
        for label, template, expected in cases(args.all_hmac):
            for skew in range(4):
                case = skew, label, template, expected
                writer.writerow((cpu, *label, skew, *measure(baseline, *case), *measure(candidate, *case)))


if __name__ == '__main__':
    main()
