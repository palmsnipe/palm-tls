#!/usr/bin/env python3
"""Check and measure one 68K-format ARMlet arithmetic request per row.

The request and external TFM arrays share the indicated offset modulo four.
Multiplication uses exact Python products. Montgomery reduction uses T/R
modulo M, where R = 2**width_bits and T is the product of two residues.
"""
import argparse
import csv
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys

LIBRARY = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(LIBRARY / 'tests'))
from crypto_oracle_test import LEFT, OUTPUT, RIGHT, request

helper = LIBRARY / 'bench/baselines/2026-12-03-arm-aes-cache/count-records.py'
spec = importlib.util.spec_from_file_location('meter', helper)
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)


def operand(label, bits):
    raw = hashlib.shake_256(label).digest(bits // 8)
    return int.from_bytes(raw, 'big') | (1 << (bits - 1)) | 1


def digits(value):
    # Each TFM digit is big endian. The least-significant digit comes first.
    return b''.join(((value >> shift) & 0xffff).to_bytes(2, 'big')
                    for shift in range(0, value.bit_length(), 16))


def cases():
    for left_bits, right_bits in ((16, 16), (32, 32), (256, 256), (384, 384), (2048, 2048),
                                  (272, 112), (112, 272), (272, 128), (2032, 2160),
                                  (16, 2048), (2048, 16), (4080, 128), (128, 4080)):
        a, b = operand(b'left', left_bits), operand(b'right', right_bits)
        yield 'generic_multiply', 0, left_bits, a, b, a * b
    for bits in (384, 2048, 4096):
        a, b = operand(b'left', bits), operand(b'right', bits)
        yield 'rsa_multiply', 11, bits, a, b, a * b
        modulus = operand(b'modulus', bits)
        # Both factors are below 2**(bits-1), hence below the odd modulus.
        value = (a >> 1) * (b >> 1)
        expected = value * pow(1 << bits, -1, modulus) % modulus
        yield 'montgomery_reduce', 12, bits, value, modulus, expected


def measure(probe, command, left, right, product, offset, alias):
    data = request(command)
    if command == 0:
        a, b, out = LEFT, RIGHT, OUTPUT
        data[1], data[2] = len(left) // 2, len(right) // 2
    else:
        # Leave room for three 8192-bit arrays with guards between them.
        data.extend(bytes(5000 - len(data)))
        a, b = 1664, 2752
        out = {'left': a, 'right': b, 'separate': 3840}[alias]
    data[LEFT:] = b'\xa5' * (len(data) - LEFT)
    if command:
        base = probe.arm.DATA + offset
        struct.pack_into('>5I', data, LEFT, base + a, base + b, base + out,
                         len(left) // 2, len(right) // 2)
    data[a:a + len(left)] = left
    data[b:b + len(right)] = right
    expected = data.copy()
    # Generic multiplication writes the full width before trimming its count.
    output = product.ljust(len(left) + len(right), b'\0') if command == 0 else product
    expected[out:out + len(output)] = output
    probe.instructions = probe.touched = probe.reserved = 0
    used = probe.arm.invoke(data, offset)
    if used != len(product) // 2 or data != expected:
        raise ValueError(f'command {command}, {len(left)}/{len(right)} bytes, '
                         f'offset {offset}, output {alias}: result, length or guard failure')
    if probe.arm.machine.reg_read(probe.arm.regs.UC_ARM_REG_SP) != probe.arm.STACK + 0x10000:
        raise ValueError('unbalanced native stack')
    metrics = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    if min(metrics) <= 0:
        raise ValueError('empty trace')
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--stack', action='store_true', help='measure touched and reserved stack bytes')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'operation', 'command', 'width_bits', 'left_digits', 'right_digits',
                     'offset', 'output', *(f'{build}_{m}' for build in ('baseline', 'candidate')
                                            for m in metrics)))
    layouts = {0: ('separate',) * 4,
               11: ('separate', 'separate', 'left', 'right'),
               12: ('left', 'separate', 'left', 'left')}
    for cpu in ('pxa255', 'pxa270'):
        baseline = meter.Probe(args.baseline, cpu, args.stack)
        candidate = meter.Probe(args.candidate, cpu, args.stack)
        for name, command, bits, a, b, expected in cases():
            left, right, product = digits(a), digits(b), digits(expected)
            for offset, alias in enumerate(layouts[command]):
                inputs = command, left, right, product, offset, alias
                old = measure(baseline, *inputs)
                new = measure(candidate, *inputs)
                writer.writerow((cpu, name, command, bits, len(left) // 2, len(right) // 2,
                                 offset, alias, *old, *new))


if __name__ == '__main__':
    main()
