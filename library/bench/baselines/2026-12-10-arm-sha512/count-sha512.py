#!/usr/bin/env python3
"""Measure checked SHA-384, SHA-512 and HMAC-SHA384 calls on both XScale models.

Each row measures a single native request. Command 14 transforms one or
four pre-padded 128-byte blocks. Command 19 handles the complete short HMAC,
including both pads, and performs four compressions.
"""
import argparse
import csv
import hashlib
import hmac
import importlib.util
from pathlib import Path
import sys

# Reuse the previous study's guard checks, request layout and Unicorn hooks.
library = next(p for p in Path(__file__).resolve().parents if (p / 'tests/crypto_oracle_test.py').is_file())
helper = library / 'bench/baselines/2026-12-10-arm-hkdf-sha384/count-hmac384.py'
spec = importlib.util.spec_from_file_location('sha_probe', helper)
sha = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sha)


def cases():
    key = bytes((i * 17 + 91) % 256 for i in range(128))
    payload = bytes((i * 73 + 41) % 256 for i in range(512))
    for name, iv in (('sha384', sha.SHA384_IV), ('sha512', sha.SHA512_IV)):
        for size in (3, 495):
            message = payload[:size]
            padded = sha.padded(message, 128)
            label = name, 14, len(padded) // 128, 0, size
            yield label, iv, padded, hashlib.new(name, message).digest()

    for key_size, size in ((0, 0), (1, 1), (48, 32), (48, 48), (48, 66),
                           (48, 71), (127, 110), (128, 111)):
        secret, message = key[:key_size], payload[:size]
        label = 'hmac_sha384', 19, 4, key_size, size
        yield label, secret, message, hmac.digest(secret, message, 'sha384')


def measure(probe, offset, label, left, right, digest):
    probe.instructions = probe.touched = probe.reserved = 0
    command = label[1]
    result = sha.invoke(probe, offset, command, left, right, 64 if command == 14 else 48)
    if result[:len(digest)] != digest:
        raise ValueError(f'{label}, offset {offset}: digest mismatch')
    metrics = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    if min(metrics) <= 0:
        raise ValueError('empty native trace')
    return result, metrics


def check_limits(probe):
    sha.check_limits(probe)
    for count in (0, 5, 255):
        data = sha.request(14)
        data[2] = count
        data[sha.LEFT:] = b'\xa5' * (len(data) - sha.LEFT)
        for offset in range(4):
            original = data.copy()
            if probe.arm.invoke(data, offset) != sha.ERROR or data != original:
                raise ValueError(f'bad transform count {count} at offset {offset}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--stack', action='store_true', help='measure touched and reserved stack bytes')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'operation', 'command', 'blocks', 'key_bytes', 'message_bytes',
                     'request_offset', *(f'{build}_{metric}' for build in ('baseline', 'candidate')
                                         for metric in metrics)))
    for cpu in ('pxa255', 'pxa270'):
        baseline = sha.meter.Probe(args.baseline, cpu, args.stack)
        candidate = sha.meter.Probe(args.candidate, cpu, args.stack)
        for label, left, right, expected in cases():
            for offset in range(4):
                inputs = offset, label, left, right, expected
                before, old = measure(baseline, *inputs)
                after, new = measure(candidate, *inputs)
                # Compare all eight state words, including SHA-384's two
                # trailing words that are absent from the public digest.
                if before != after:
                    raise ValueError(f'{cpu}, {label}, offset {offset}: native output mismatch')
                writer.writerow((cpu, *label, offset, *old, *new))
        check_limits(baseline)
        check_limits(candidate)


if __name__ == '__main__':
    main()
