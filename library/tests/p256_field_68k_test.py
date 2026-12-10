#!/usr/bin/env python3
"""Check the linked 68K P-256 field kernels against Python integers."""
import argparse
import itertools
import random
import statistics
import struct
from pathlib import Path

from crypto_oracle_test import P
from p256_fixed_68k_test import M68k

LIMBS = struct.Struct('>16H')
MONTGOMERY_INVERSE = pow(1 << 256, -1, P)
OPERATIONS = {'multiply': 'FeMultiplyPublic', 'square': 'FeSquarePublic',
              'add': 'FeAdd', 'subtract': 'FeSubtract',
              'public_add': 'FeAddPublic', 'public_subtract': 'FeSubtractPublic'}


def encode(value):
    return LIMBS.pack(*((value >> (16 * i)) & 0xffff for i in range(16)))


def check(cpu, operation, a, b=None, alias=None, trace=False):
    left, right, output = 0x101002, 0x102002, 0x103002
    emulator = cpu.cpu
    emulator.mem_write(left - 2, b'OK' + encode(a) + b'OK')
    if b is not None:
        emulator.mem_write(right - 2, b'OK' + encode(b) + b'OK')
    if alias == 'left':
        output = left
    elif alias == 'right':
        output = right
    else:
        emulator.mem_write(output - 2, b'OK' + b'\xa5' * LIMBS.size + b'OK')
    args = (output, left) if b is None else (output, left, right)
    _, (instructions, _, _) = cpu.invoke(OPERATIONS[operation], args, trace)
    data = emulator.mem_read(output - 2, LIMBS.size + 4)
    if operation in ('add', 'public_add'):
        expected = (a + b) % P
    elif operation in ('subtract', 'public_subtract'):
        expected = (a - b) % P
    else:
        expected = (a * (a if b is None else b) * MONTGOMERY_INVERSE) % P
    assert data == b'OK' + encode(expected) + b'OK', (operation, hex(a), b, alias)
    if output != left:
        assert emulator.mem_read(left, LIMBS.size) == encode(a)
    if b is not None and output != right:
        assert emulator.mem_read(right, LIMBS.size) == encode(b)
    return instructions


def check_comba(cpu):
    # Check the unreduced products directly, including sign-extended words,
    # both signs of the Karatsuba differences, and carries into the top long.
    left, right, out = 0x101002, 0x102002, 0x103002
    limit = 1 << 128
    half = 1 << 64
    edges = [0, 1, limit - 1, limit - 2, half - 1, half, half + 1,
             (half - 1) * half, limit - half - 1, (half // 2) * (half + 1)]
    edges.extend(word << (16 * i) for word in (0x8000, 0xffff) for i in range(8))
    # Exercise doubled cross-term carries and a zero difference between halves.
    edges.extend((0xffff0001ffff0001, 0xfffefffefffefffe,
                  0xffffffff0000ffff * (half + 1)))
    rng = random.Random(68008)
    pairs = list(itertools.product(edges, repeat=2))
    pairs.extend((rng.randrange(limit), rng.randrange(limit)) for _ in range(256))
    multipliers = [name for name in ('MultiplyPublic128', 'PalmCombaMultiplyPublic8')
                   if name in cpu.symbols]
    squares = [name for name in ('SquarePublic128', 'PalmCombaSquarePublic8')
               if name in cpu.symbols]
    assert multipliers and squares
    for a, b in pairs:
        y = encode(b)[:16]
        cpu.cpu.mem_write(right, y)
        # Combine the two patterns to exercise cross terms in the square.
        cases = [(symbol, a, (out, left, right), a * b) for symbol in multipliers]
        cases.extend((symbol, a | b, (out, left), (a | b) ** 2) for symbol in squares)
        for symbol, value, args, expected in cases:
            x = encode(value)[:16]
            cpu.cpu.mem_write(left, x)
            cpu.cpu.mem_write(out - 2, b'OK' + b'\xa5' * 32 + b'OK')
            cpu.invoke(symbol, args, False)
            assert cpu.cpu.mem_read(out - 2, 36) == b'OK' + expected.to_bytes(32, 'big') + b'OK'
            assert cpu.cpu.mem_read(left, 16) == x and cpu.cpu.mem_read(right, 16) == y
    return (len(multipliers) + len(squares)) * len(pairs)


def check_reduction(cpu):
    # With zero low limbs, Montgomery cancellation leaves the high half
    # intact. Exercise the comparison at and around each limb of p.
    out, product = 0x101002, 0x102002
    radix = 1 << 256
    values = [P * radix]
    for bit in range(0, 256, 16):
        values.extend(((P - (1 << bit)) * radix, (P + (1 << bit)) * radix))
    # Stress carries between the eight 32-bit cancellation rounds, including
    # arbitrary products up to the single-subtraction bound T < p*radix.
    values.extend((0, 1, radix - 1, P * radix - 1))
    for digit in range(8):
        mask = ((1 << 32) - 1) << (32 * digit)
        values.extend((mask, radix - 1 - mask, (P - 1) * radix + mask))
    rng = random.Random(68032)
    values.extend(rng.randrange(P * radix) for _ in range(256))
    native_order = 'ReducePublicProduct' in cpu.symbols
    reducer = 'ReducePublicProduct' if native_order else 'FeMontgomeryReducePublic'
    for value in values:
        if native_order:
            wide = (value % (1 << 512)).to_bytes(64, 'big')
        else:
            wide = encode(value) + encode(value >> 256)
        wide += struct.pack('>H', value >> 512)
        cpu.cpu.mem_write(product - 2, b'OK' + wide + b'OK')
        cpu.cpu.mem_write(out - 2, b'OK' + b'\xa5' * LIMBS.size + b'OK')
        cpu.invoke(reducer, (out, product), False)
        expected = encode(value * MONTGOMERY_INVERSE % P)
        assert cpu.cpu.mem_read(out - 2, LIMBS.size + 4) == b'OK' + expected + b'OK', hex(value)
        assert cpu.cpu.mem_read(product - 2, 2) == cpu.cpu.mem_read(product + len(wide), 2) == b'OK'
    return len(values)


def check_batch_normalization(cpu):
    points, products = 0x101002, 0x102002
    radix = 1 << 256
    rng = random.Random(6864)
    cases = 0
    for count in (3, 4, 14):
        for first_z in (1, 2, 1 << 224, P - 2, P - 1, 0, None):
            original, expected = bytearray(), bytearray()
            for i in range(count):
                x, y = rng.randrange(P), rng.randrange(P)
                z = rng.randrange(1, P) if first_z is None else (first_z if i == 0 else 1)
                original.extend(b''.join(encode(c * radix % P) for c in (x, y, z)))
                if z:
                    inv = pow(z, -1, P)
                    expected.extend(b''.join(encode(c * radix % P) for c in
                                             (x * inv**2, y * inv**3, 1)))
            cpu.cpu.mem_write(points - 2, b'OK' + bytes(original) + b'OK')
            cpu.cpu.mem_write(products - 2, b'OK' + bytes(count * LIMBS.size) + b'OK')
            # The 68K ABI passes unsigned in a 16-bit stack slot.
            packed = struct.pack('>IHI', points, count, products)
            status, _ = cpu.invoke('NormalizePublicPoints', packed, False)
            assert (status == 0) == (first_z != 0)
            want = expected if first_z != 0 else original
            assert cpu.cpu.mem_read(points - 2, len(original) + 4) == b'OK' + want + b'OK'
            assert cpu.cpu.mem_read(products - 2, 2) == cpu.cpu.mem_read(products + count * LIMBS.size, 2) == b'OK'
            cases += count
    return cases


def check_public_inverse(cpu):
    src, out = 0x101002, 0x102002
    radix = 1 << 256
    rng = random.Random(68192)
    values = [0, 1, 2, 1 << 224, P - 2, P - 1,
              *(rng.randrange(1, P) for _ in range(32))]
    for value in values:
        cpu.cpu.mem_write(src, encode(value * radix % P))
        cpu.cpu.mem_write(out - 2, b'OK' + bytes(32) + b'OK')
        status, _ = cpu.invoke('FeInversePublic', (out, src), False)
        assert (status == 0) == bool(value)
        want = encode(pow(value, -1, P) * radix % P) if value else bytes(32)
        assert cpu.cpu.mem_read(out - 2, 36) == b'OK' + want + b'OK'
    return len(values)


def verify(cpu):
    half = 1 << 128
    edges = (0, 1, 2, (1 << 16) - 1, half - 1, half, half + 1,
             2 * half - 1, half * (half // 2 - 1) + (half - 1), P - 2, P - 1)
    rng = random.Random(68128)
    products = list(itertools.product(edges, repeat=2))
    products.extend((rng.randrange(P), rng.randrange(P)) for _ in range(256))
    squares = (*edges, *(rng.randrange(P) for _ in range(256)))
    count = check_comba(cpu)
    for a, b in products:
        check(cpu, 'multiply', a, b)
        count += 1
        for alias in (None, 'left', 'right'):
            check(cpu, 'add', a, b, alias)
            check(cpu, 'subtract', a, b, alias)
            count += 2
            for op in ('public_add', 'public_subtract'):
                if OPERATIONS[op] in cpu.symbols:
                    check(cpu, op, a, b, alias)
                    count += 1
    # Carry and borrow through consecutive zero or FFFF limbs, including
    # across each nonzero coefficient of the sparse prime and the top word.
    for bit in range(16, 256, 16):
        unit = 1 << bit
        for a, b in ((P - unit, unit), (0, unit), (unit - 1, P - 1)):
            for op in ('public_add', 'public_subtract'):
                if OPERATIONS[op] in cpu.symbols:
                    check(cpu, op, a, b)
                    count += 1
    for a in squares:
        check(cpu, 'square', a)
        count += 1
    for a, b in itertools.product(edges, repeat=2):
        check(cpu, 'multiply', a, b, alias='left')
        check(cpu, 'multiply', a, b, alias='right')
        count += 2
    for a in edges:
        check(cpu, 'square', a, alias='left')
        count += 1
    if 'NormalizePublicPoints' in cpu.symbols:
        count += check_batch_normalization(cpu)
    if 'FeInversePublic' in cpu.symbols:
        count += check_public_inverse(cpu)
    return count + check_reduction(cpu)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--baseline', type=Path, help='compare instructions on 32 identical fixtures')
    args = parser.parse_args()
    candidate = M68k(args.elf, args.nm)
    print(f'# {verify(candidate)} linked field cases passed')
    if args.baseline:
        baseline = M68k(args.baseline, args.nm)
        rng = random.Random(68016)
        pairs = [(rng.randrange(P), rng.randrange(P)) for _ in range(32)]
        print('variant,operation,median_instructions,min_instructions,max_instructions')
        for name, cpu in (('baseline', baseline), ('candidate', candidate)):
            for operation in OPERATIONS:
                if OPERATIONS[operation] not in cpu.symbols:
                    continue
                counts = [check(cpu, operation, a, None if operation == 'square' else b,
                                trace=True) for a, b in pairs]
                print(f'{name},{operation},{statistics.median(counts):g},{min(counts)},{max(counts)}')


if __name__ == '__main__':
    main()
