#!/usr/bin/env python3
"""Check and measure a single RSA public operation in the supplied ARMlet.

The native input arrays have fixed width. Only significant 16-bit digits
may be written. The stack run measures one aligned full-width input per
modulus width and CPU to limit the cost of per-instruction SP tracing.
"""
import argparse
import csv
import importlib.util
from pathlib import Path
import sys

library = next(p for p in Path(__file__).resolve().parents if (p / 'tests/crypto_oracle_test.py').is_file())
sys.path.insert(0, str(library / 'tests'))
from crypto_oracle_test import ERROR, LEFT, OUTPUT, RIGHT, request

helper = library / 'bench/baselines/2026-12-10-arm-rsa/count-rsa.py'
spec = importlib.util.spec_from_file_location('rsa', helper)
rsa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rsa)


def prepare(bits, value, modulus):
    width = bits // 8
    data = request(20)
    data[1] = bits // 32
    data[LEFT:] = b'\xa5' * (len(data) - LEFT)
    data[LEFT:LEFT + width] = rsa.digits(value).ljust(width, b'\0')
    data[RIGHT:RIGHT + width] = rsa.digits(modulus).ljust(width, b'\0')
    data.extend(b'\x5a' * 16)
    return data


def invoke(probe, data, offset, result=None):
    arm = probe.arm
    expected = data.copy()
    used = ERROR
    if result is not None:
        digits = rsa.digits(result)
        used = len(digits) // 2
        expected[OUTPUT:OUTPUT + len(digits)] = digits
    prefix = b'\x5a' * offset
    if offset:
        arm.machine.mem_write(arm.DATA, prefix)
    probe.instructions = probe.touched = probe.reserved = 0
    status = arm.invoke(data, offset)
    if status != used or data != expected or (offset and arm.machine.mem_read(arm.DATA, offset) != prefix):
        raise ValueError(f'header {expected[:4].hex()}, offset {offset}: '
                         f'expected return {used}, got {status}, or buffer mismatch')
    if arm.machine.reg_read(arm.regs.UC_ARM_REG_SP) != arm.STACK + 0x10000:
        raise ValueError('unbalanced native stack')
    metrics = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    if min(metrics) <= 0:
        raise ValueError('empty trace')
    return used, *metrics


def check_rejections(probe):
    for bits in (2048, 3072, 4096):
        m = rsa.operand(b'modulus', bits)
        for x, bad_m in ((m, m), (m + 1, m), (1, m - 1), (1, (m >> 1) | 1), (0, 0)):
            for offset in range(4):
                invoke(probe, prepare(bits, x, bad_m), offset)
    for index, value in ((0, 2), (2, 1), (2, 255)):
        data = prepare(2048, 1, rsa.operand(b'modulus', 2048))
        data[index] = value
        invoke(probe, data, 1)
    for words in (0, 1, 63, 65, 95, 97, 127, 129, 255):
        data = prepare(4096, 1, (1 << 4096) - 1)
        data[1] = words
        invoke(probe, data, 2)


def vectors(bits, stack):
    radix = 1 << bits
    modulus = rsa.operand(b'modulus', bits)
    value = radix // 2 + rsa.operand(b'representative', bits) % (modulus - radix // 2)
    yield 'representative', value, modulus
    if not stack:
        yield 'zero', 0, modulus
        yield 'one', 1, modulus
        yield 'minus_one', modulus - 1, modulus
        yield 'small_modulus', radix // 2 - 1, radix // 2 + 1
        yield 'large_modulus', radix - 3, radix - 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('--stack', action='store_true', help='measure peak touched and reserved stack bytes')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'command', 'modulus_bits', 'case', 'offset', 'result_digits', *metrics))
    for cpu in ('pxa255', 'pxa270'):
        probe = rsa.meter.Probe(args.image, cpu, args.stack)
        if not args.stack:
            check_rejections(probe)
        for bits in (2048, 3072, 4096):
            for name, value, modulus in vectors(bits, args.stack):
                expected = pow(value, 65537, modulus)
                for offset in range(1 if args.stack else 4):
                    measured = invoke(probe, prepare(bits, value, modulus), offset, expected)
                    writer.writerow((cpu, 20, bits, name, offset, *measured))


if __name__ == '__main__':
    main()
