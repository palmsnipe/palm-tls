#!/usr/bin/env python3
"""Compare four SHA-384 compressions with one short HMAC-SHA384 ARMlet request.

The transform sequence builds and marshals its pads in Python. Counts include
only instructions inside the native image. Peak stack is the maximum across
all calls in one operation. The input and output guards are checked per call.
"""
import argparse
import csv
import hashlib
import hmac
import importlib.util
from pathlib import Path
import sys

LIBRARY = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(LIBRARY / 'tests'))
from crypto_oracle_test import ERROR, LEFT, OUTPUT, RIGHT, SUCCESS, request

meter_path = LIBRARY / 'bench/baselines/2026-12-03-arm-aes-cache/count-records.py'
spec = importlib.util.spec_from_file_location('meter', meter_path)
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)

SHA256_IV = bytes.fromhex('6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19')
SHA384_IV = bytes.fromhex('cbbb9d5dc1059ed8 629a292a367cd507 9159015a3070dd17 152fecd8f70e5939 '
                          '67332667ffc00b31 8eb44a8768581511 db0c2e0d64f98fa7 47b5481dbefa4fa4')
SHA512_IV = bytes.fromhex('6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b a54ff53a5f1d36f1 '
                          '510e527fade682d1 9b05688c2b3e6c1f 1f83d9abfb41bd6b 5be0cd19137e2179')


def invoke(probe, offset, command, left, right, size):
    data = request(command)
    data[LEFT:] = b'\xa5' * (len(data) - LEFT)
    data[LEFT:LEFT + len(left)] = left
    data[RIGHT:RIGHT + len(right)] = right
    if command in (15, 19):
        data[1], data[2] = len(left), len(right)
    else:
        data[2] = len(right) // (64 if command == 2 else 128)
    expected = data.copy()
    status = probe.arm.invoke(data, offset)
    expected[OUTPUT:OUTPUT + size] = data[OUTPUT:OUTPUT + size]
    if status != SUCCESS or data != expected:
        raise ValueError(f'command {command}, offset {offset}: status or guard failure')
    if probe.arm.machine.reg_read(probe.arm.regs.UC_ARM_REG_SP) != probe.arm.STACK + 0x10000:
        raise ValueError(f'command {command} left an unbalanced stack')
    return bytes(data[OUTPUT:OUTPUT + size])


def padded(message, block_size, prefix=0):
    length_bytes = block_size // 8
    zero_bytes = (-1 - len(message) - length_bytes) % block_size
    bits = 8 * (prefix + len(message))
    return message + b'\x80' + bytes(zero_bytes) + bits.to_bytes(length_bytes, 'big')


def four_transforms(probe, offset, key, message):
    pad = key.ljust(128, b'\0')
    for constant in (0x36, 0x5c):
        first = bytes(x ^ constant for x in pad)
        final = padded(message, 128, prefix=128)
        if len(final) != 128:
            raise ValueError('the input needs a fifth compression block')
        state = invoke(probe, offset, 14, SHA384_IV, first, 64)
        message = invoke(probe, offset, 14, state, final, 64)[:48]
    return message


def measure(probe, offset, operation, key, message, baseline):
    probe.instructions = probe.touched = probe.reserved = 0
    if operation == 'hmac_sha384':
        expected = hmac.digest(key, message, 'sha384')
        if baseline:
            result = four_transforms(probe, offset, key, message)
        else:
            result = invoke(probe, offset, 19, key, message, 48)
    elif operation == 'hmac_sha256':
        expected = hmac.digest(key, message, 'sha256')
        result = invoke(probe, offset, 15, key, message, 32)
    elif operation == 'sha256':
        expected = hashlib.sha256(message).digest()
        result = invoke(probe, offset, 2, SHA256_IV, padded(message, 64), 32)
    else:
        expected = hashlib.sha512(message).digest()
        result = invoke(probe, offset, 14, SHA512_IV, padded(message, 128), 64)
    if result != expected:
        raise ValueError(f'{operation}, offset {offset}: digest mismatch')
    metrics = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    if min(metrics) <= 0:
        raise ValueError('empty native trace')
    return metrics


def check_limits(probe):
    for key_length, length in ((129, 0), (128, 112), (255, 255)):
        data = request(19)
        data[1], data[2] = key_length, length
        data[LEFT:] = b'\xa5' * (len(data) - LEFT)
        for offset in range(4):
            original = data.copy()
            if probe.arm.invoke(data, offset) != ERROR or data != original:
                raise ValueError(f'accepted {key_length}-byte key and {length}-byte message')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--stack', action='store_true')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'operation', 'key_bytes', 'message_bytes', 'request_offset',
                     'baseline_calls', 'candidate_calls',
                     *(f'{build}_{metric}' for build in ('baseline', 'candidate') for metric in metrics)))
    key = bytes((i * 17 + 91) % 256 for i in range(128))
    message = bytes((i * 73 + 41) % 256 for i in range(512))
    cases = [('hmac_sha384', k, n) for k, n in ((0, 0), (1, 1), (48, 32), (48, 48),
                                               (48, 66), (48, 71), (127, 110), (128, 111))]
    cases += [('hmac_sha256', 32, 55), ('hmac_sha256', 64, 119),
              ('sha256', 0, 3), ('sha256', 0, 503), ('sha512', 0, 3), ('sha512', 0, 495)]
    for cpu in ('pxa255', 'pxa270'):
        baseline = meter.Probe(args.baseline, cpu, args.stack)
        candidate = meter.Probe(args.candidate, cpu, args.stack)
        for operation, key_length, length in cases:
            for offset in range(4):
                inputs = offset, operation, key[:key_length], message[:length]
                old = measure(baseline, *inputs, True)
                new = measure(candidate, *inputs, False)
                calls = 4 if operation == 'hmac_sha384' else 1
                writer.writerow((cpu, operation, key_length, length, offset, calls, 1, *old, *new))
        check_limits(candidate)


if __name__ == '__main__':
    main()
