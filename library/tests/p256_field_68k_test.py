#!/usr/bin/env python3
"""Check the linked 68K P-256 field kernels against Python integers."""
import argparse
import itertools
import random
import statistics
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE, m68k_const

from crypto_oracle_test import G, P, add
from p256_fixed_68k_test import M68k

LIMBS = struct.Struct('>16H')
MONTGOMERY_INVERSE = pow(1 << 256, -1, P)
OPERATIONS = {'multiply': 'FeMultiplyPublic', 'square': 'FeSquarePublic',
              'private_multiply': 'FeMultiply', 'private_square': 'FeSquare',
              'add': 'FeAdd', 'subtract': 'FeSubtract',
              'public_add': 'FeAddPublic', 'public_subtract': 'FeSubtractPublic'}


def encode(value):
    return LIMBS.pack(*((value >> (16 * i)) & 0xffff for i in range(16)))


def check(cpu, operation, a, b=None, alias=None, trace=False):
    left, right, output = 0x101002, 0x102002, 0x103002
    if alias == 'both':
        assert a == b
        right = left
    emulator = cpu.cpu
    emulator.mem_write(left - 2, b'OK' + encode(a) + b'OK')
    if b is not None:
        emulator.mem_write(right - 2, b'OK' + encode(b) + b'OK')
    if alias in ('left', 'both'):
        output = left
    elif alias == 'right':
        output = right
    else:
        emulator.mem_write(output - 2, b'OK' + b'\xa5' * LIMBS.size + b'OK')
    args = (output, left) if b is None else (output, left, right)
    _, execution = cpu.invoke(OPERATIONS[operation], args, trace)
    data = emulator.mem_read(output - 2, LIMBS.size + 4)
    if operation in ('add', 'public_add'):
        expected = (a + b) % P
    elif operation in ('subtract', 'public_subtract'):
        expected = (a - b) % P
    else:
        expected = (a * (a if b is None else b) * MONTGOMERY_INVERSE) % P
    assert data == b'OK' + encode(expected) + b'OK', (operation, hex(a), b, alias)
    if output != left:
        assert emulator.mem_read(left - 2, LIMBS.size + 4) == b'OK' + encode(a) + b'OK'
    if b is not None and output != right:
        assert emulator.mem_read(right - 2, LIMBS.size + 4) == b'OK' + encode(b) + b'OK'
    return execution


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
    # Isolate the odd columns of a 64-bit product, then put all four
    # terms into the middle odd column with both carries into the next.
    even = 0x0000ffff0000ffff
    odd = even << 16
    pairs.extend(((even, odd), (odd, even), (half - 1, half - 3)))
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


def check_wide_reduction(machine, reducer, value, trace=False):
    out, product = 0x101002, 0x102002
    if reducer in ('ReducePublicProduct', 'ReducePrivateProduct'):
        wide = (value % (1 << 512)).to_bytes(64, 'big')
    else:
        wide = encode(value) + encode(value >> 256)
    if reducer != 'ReducePrivateProduct':
        wide += struct.pack('>H', value >> 512)
    machine.cpu.mem_write(product - 2, b'OK' + wide + b'OK')
    machine.cpu.mem_write(out - 2, b'OK' + b'\xa5' * LIMBS.size + b'OK')
    _, execution = machine.invoke(reducer, (out, product), trace)
    expected = encode(value * MONTGOMERY_INVERSE % P)
    assert machine.cpu.mem_read(out - 2, LIMBS.size + 4) == b'OK' + expected + b'OK', hex(value)
    assert machine.cpu.mem_read(product - 2, 2) == machine.cpu.mem_read(product + len(wide), 2) == b'OK'
    return execution


def check_reduction(cpu):
    # With zero low limbs, Montgomery cancellation leaves the high half
    # intact. Exercise the comparison at and around each limb of p.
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
    reducer = 'ReducePublicProduct' if 'ReducePublicProduct' in cpu.symbols else 'FeMontgomeryReducePublic'
    for value in values:
        check_wide_reduction(cpu, reducer, value)
    return len(values)


def check_private_reduction(machine):
    radix = 1 << 256
    reducer = 'ReducePrivateProduct' if 'ReducePrivateProduct' in machine.symbols else 'FeMontgomeryReduce'
    values = [0, 1, P - 1, P, P + 1, radix - 1, (P - 1)**2, P * radix - 1]
    # Force the pre-subtraction result to lie on each side of p and of
    # the extra carry bit at R. For x >= p, T = xR - (R-1)p cancels
    # with multiplier R-1 and still satisfies the field bound T < pR.
    for x in (1, P - 1, P, P + 1, radix - 1, radix, radix + 1, 2 * P - 1):
        values.append(x * radix if x < P else (x - P) * radix + P)
    traces = {check_wide_reduction(machine, reducer, value, trace=True) for value in values}
    assert len(traces) == 1, 'private reduction has input-dependent instructions or addresses'
    count = len(values)
    values = []
    for shift in range(0, 256, 16):
        unit = 1 << shift
        values.extend(((P - unit) * radix, unit * radix - 1, (P - 1) * radix + unit))
    rng = random.Random(68117)
    values.extend(rng.randrange(P * radix) for _ in range(256))
    for value in values:
        check_wide_reduction(machine, reducer, value)
    return count + len(values)


def check_private_schedule(machine):
    # A fixed instruction trace alone cannot detect the 68000 MULU's
    # source-population-dependent cycle count. Read the actual source of
    # every word multiply in the entire private field operation.
    data_regs = [getattr(m68k_const, f'UC_M68K_REG_D{i}') for i in range(8)]
    sources = []

    def record(cpu, pc, size, _):
        opcode = int.from_bytes(cpu.mem_read(pc, 2), 'big')
        if opcode & 0xf1c0 == 0xc0c0:  # MULU.W <ea>,Dn
            assert opcode & 0x38 == 0, 'expected MULU data-register source'
            sources.append(cpu.reg_read(data_regs[opcode & 7]) & 0xffff)

    alternating = int('ffff0000' * 8, 16) % P
    rng = random.Random(68256)
    pairs = ((0, 0), (1, P - 1), (P - 1, P - 1), (alternating, P - alternating),
             (1 << 128, (1 << 128) - 1), (rng.randrange(P), rng.randrange(P)))
    karatsuba = 'PalmMultiplyPrivate256' in machine.symbols
    for op, mulu_count in (('private_multiply', 144 if karatsuba else 512),
                           ('private_square', 90 if karatsuba else 272)):
        traces = set()
        machine.cpu.ctl_flush_tb()
        hook = machine.cpu.hook_add(UC_HOOK_CODE, record)
        try:
            for a, b in pairs:
                sources.clear()
                traces.add(check(machine, op, a, None if op == 'private_square' else b, trace=True))
                assert len(sources) == mulu_count, (op, len(sources))
                assert all(x ^ y == 0xffff for x, y in zip(sources[::2], sources[1::2])), op
        finally:
            machine.cpu.hook_del(hook)
            machine.cpu.ctl_flush_tb()
        assert len(traces) == 1, f'{op} has input-dependent instructions or addresses'
        print(f'# {op}: {mulu_count // 2} complementary MULU pairs and identical traces on {len(pairs)} inputs')
    return 2 * len(pairs)


def doubling_cases():
    # The private half operates on t = (X^2 - Z^4)R mod p. Construct real
    # curve points for each side of the t + p carry boundary, including
    # even values where adding p must be masked off.
    boundary = (1 << 256) - P
    b = (G[1]**2 - G[0]**3 + 3 * G[0]) % P
    cases = [(None, 0), (G, 1), (G, P - 1)]
    for t in (1, 2, boundary - 2, boundary - 1, boundary, boundary + 1,
              boundary + 2, P - 3, P - 2, P - 1):
        for z in range(1, 64):
            x2 = (1 + t * MONTGOMERY_INVERSE * pow(z, -4, P)) % P
            x = pow(x2, (P + 1) // 4, P)
            y2 = (x**3 - 3 * x + b) % P
            y = pow(y2, (P + 1) // 4, P)
            if x*x % P == x2 and y*y % P == y2:
                cases.append(((x, y), z))
                break
        else:
            raise AssertionError(f'no doubling fixture for {t:#x}')
    rng = random.Random(68257)
    point = G
    while len(cases) < 32:
        point = add(point, G)
        cases.append((point, rng.randrange(1, P)))
    return cases


def jacobian(point, z):
    coordinates = (point[0] * z**2, point[1] * z**3, z) if point else (0, 0, 0)
    return b'OK' + b''.join(encode((c << 256) % P) for c in coordinates) + b'OK'


def check_doubling(machine, cases, baseline=False):
    address = 0x101002
    traces = []
    for point, z in cases:
        machine.cpu.mem_write(address - 2, jacobian(point, z))
        _, trace = machine.invoke('PointDouble', (address,), True)
        traces.append(trace)
        actual = machine.cpu.mem_read(address - 2, 3 * LIMBS.size + 4)
        # Double in affine coordinates independently. With input Y = y*z^3
        # the scaled formula must return Z' = Y*z, even for a blinded point.
        doubled = add(point, point)
        new_z = point[1] * z**4 % P if point else 0
        expected = jacobian(doubled, new_z)
        if baseline and actual != expected:
            expected = jacobian(doubled, 2 * new_z)  # Earlier Z' = 2YZ.
        assert actual == expected, (point, z)
    assert len(set(traces)) == 1, 'private doubling has input-dependent instructions or addresses'
    return [trace[0] for trace in traces]


def check_public_points(machine, cases):
    left, right, out = 0x101002, 0x102002, 0x103002
    cpu = machine.cpu
    count = 0
    for point, z in cases:
        original = jacobian(point, z)
        double_z = point[1] * z**4 % P if point else 0  # YZ
        cpu.mem_write(left - 2, original)
        machine.invoke('PointDoublePublic', (left,), False)
        assert cpu.mem_read(left - 2, len(original)) == jacobian(add(point, point), double_z)
        count += 1
        if point is None:
            continue  # The caller handles infinity before mixed addition.
        other = G if point[0] != G[0] else add(G, G)
        for affine in (other, point, (point[0], P - point[1])):
            operand = b'OK' + b''.join(encode((c << 256) % P) for c in affine) + b'OK'
            # Ordinary sums have Z' = Z*(x2*Z^2 - X). Equal points double
            # at YZ, and opposite points must give the all-zero infinity.
            sum_z = double_z if point == affine else (affine[0] - point[0]) * z**3 % P
            expected = jacobian(add(point, affine), sum_z)
            for dest in (left, out):
                cpu.mem_write(left - 2, original)
                cpu.mem_write(right - 2, operand)
                cpu.mem_write(out - 2, b'OK' + b'\xa5' * (3 * LIMBS.size) + b'OK')
                machine.invoke('PointMixedSumPublic', (dest, left, right), False)
                assert cpu.mem_read(dest - 2, len(expected)) == expected, (point, z, affine, dest)
                assert cpu.mem_read(right - 2, len(operand)) == operand
                if dest != left:
                    assert cpu.mem_read(left - 2, len(original)) == original
                count += 1
    return count


def check_selection(machine):
    table, out = 0x101002, 0x103002
    rng = random.Random(68063)
    count = 0
    for rows, stride in ((63, 64), (15, 96)):
        data = rng.randbytes(rows * stride)
        machine.cpu.mem_write(table, data)
        traces = set()
        for digit in range(rows + 1):
            machine.cpu.mem_write(out - 2, b'OK' + b'\xa5' * 64 + b'OK')
            args = struct.pack('>IIHHH', out, table, rows, stride, digit)
            _, trace = machine.invoke('SelectAffine', args, True)
            traces.add(trace)
            offset = (max(1, digit) - 1) * stride  # zero selects the dummy first row
            assert machine.cpu.mem_read(out - 2, 68) == b'OK' + data[offset:offset + 64] + b'OK'
            count += 1
        assert len(traces) == 1, 'private selection has digit-dependent instructions or addresses'
        assert machine.cpu.mem_read(table, len(data)) == data
    return count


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
        check(cpu, 'private_multiply', a, b)
        count += 2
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
        check(cpu, 'private_square', a)
        count += 2
    for a, b in itertools.product(edges, repeat=2):
        for op in ('multiply', 'private_multiply'):
            check(cpu, op, a, b, alias='left')
            check(cpu, op, a, b, alias='right')
            count += 2
    for a in edges:
        check(cpu, 'square', a, alias='left')
        check(cpu, 'private_square', a, alias='left')
        check(cpu, 'private_multiply', a, a, alias='both')
        count += 3
    if 'NormalizePublicPoints' in cpu.symbols:
        count += check_batch_normalization(cpu)
    if 'FeInversePublic' in cpu.symbols:
        count += check_public_inverse(cpu)
    if 'SelectAffine' in cpu.symbols:
        count += check_selection(cpu)
    return count + check_reduction(cpu) + check_private_reduction(cpu) + check_private_schedule(cpu)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--baseline', type=Path, help='compare instructions on 32 identical fixtures')
    args = parser.parse_args()
    candidate = M68k(args.elf, args.nm)
    cases = doubling_cases()
    doubles = check_doubling(candidate, cases)
    public = check_public_points(candidate, cases)
    print(f'# {verify(candidate) + len(cases) + public} linked field and point cases passed')
    if args.baseline:
        baseline = M68k(args.baseline, args.nm)
        rng = random.Random(68016)
        pairs = [(rng.randrange(P), rng.randrange(P)) for _ in range(32)]
        print('variant,operation,median_instructions,min_instructions,max_instructions')
        for name, cpu in (('baseline', baseline), ('candidate', candidate)):
            if 'PointDouble' in cpu.symbols:
                counts = doubles if cpu is candidate else check_doubling(cpu, cases, baseline=True)
                print(f'{name},private_double,{statistics.median(counts):g},{min(counts)},{max(counts)}')
            for operation in OPERATIONS:
                if OPERATIONS[operation] not in cpu.symbols:
                    continue
                counts = [check(cpu, operation, a, None if operation.endswith('square') else b,
                                trace=True)[0] for a, b in pairs]
                print(f'{name},{operation},{statistics.median(counts):g},{min(counts)},{max(counts)}')


if __name__ == '__main__':
    main()
