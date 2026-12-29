#!/usr/bin/env python3
"""Verify X25519 field results and instruction/address traces on the linked 68000 code."""
import argparse
import itertools
import random
import runpy
import statistics
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE, m68k_const

from p256_fixed_68k_test import M68k

P = (1 << 255) - 19
LIMIT = 1 << 256
WORDS = struct.Struct('>16H')
OPERATIONS = {'multiply': 'FieldMultiply', 'square': 'FieldSquare',
              'peer_multiply': 'FieldMultiplyByPublic', 'add': 'FieldAdd',
              'subtract': 'FieldSubtract'}


def encode(value):
    return WORDS.pack(*((value >> (16 * i)) & 0xffff for i in range(16)))


def decode(data):
    return sum(word << (16 * i) for i, word in enumerate(WORDS.unpack(data)))


def check(machine, operation, a, b=None, alias=None, trace=False):
    left, right, output = 0x101002, 0x102002, 0x103002
    memory = machine.cpu
    memory.mem_write(left - 2, b'OK' + encode(a) + b'OK')
    if b is not None:
        memory.mem_write(right - 2, b'OK' + encode(b) + b'OK')
    if alias == 'left':
        output = left
    elif alias == 'right':
        output = right
    else:
        memory.mem_write(output - 2, b'OK' + b'\xa5' * WORDS.size + b'OK')
    args = (output, left) if b is None else (output, left, right)
    if operation == 'peer_multiply' and OPERATIONS[operation] not in machine.symbols:
        # The current compiler inlines the field wrapper into the ladder.
        # Exercise the same two linked calls, including the exact product
        # boundary and both operand aliases during reduction.
        product = 0x104002
        memory.mem_write(product - 2, b'OK' + b'\xa5' * 64 + b'OK')
        _, first = machine.invoke('PalmMultiplyByPublic256', (product, left, right), trace)
        assert memory.mem_read(product - 2, 68) == b'OK' + (a * b).to_bytes(64, 'big') + b'OK'
        _, second = machine.invoke('ReduceProduct', (output, product), trace)
        result = first[0] + second[0], first[1] + second[1], (first[2], second[2])
    else:
        _, result = machine.invoke(OPERATIONS[operation], args, trace)
    data = memory.mem_read(output - 2, WORDS.size + 4)
    value = decode(data[2:-2])
    assert data[:2] == data[-2:] == b'OK'
    if operation == 'add':
        expected = a + b
    elif operation == 'subtract':
        expected = a - b
    else:
        expected = a * (a if b is None else b)
    assert value % P == expected % P, (operation, hex(a), b, alias)
    if output != left:
        assert memory.mem_read(left, WORDS.size) == encode(a)
    if b is not None and output != right:
        assert memory.mem_read(right, WORDS.size) == encode(b)
    return result


def check_doubling(machine, pairs):
    # For A=(4k+1)t and B=(4k+3)t, AA+k*(AA-BB) = t^2. Since
    # AA < BB, the field subtraction first adds 2^256-38. At t=256
    # the first carry fold wraps and the final +38 crosses limb zero.
    k = 121665
    boundaries = [((4 * k + 1) * t, (4 * k + 3) * t) for t in (6, 7, 255, 256, 257)]
    point, a, b = 0x101002, 0x102002, 0x103002
    cpu = machine.cpu
    traces = set()
    for x, y in boundaries + pairs:
        for addr, data in ((point, b'\xa5' * 64), (a, encode(x)), (b, encode(y))):
            cpu.mem_write(addr - 2, b'OK' + data + b'OK')
        _, trace = machine.invoke('DoubleFromSumDifference', (point, a, b), True)
        traces.add(trace)
        for addr, size in ((point, 64), (a, 32), (b, 32)):
            assert cpu.mem_read(addr - 2, 2) == cpu.mem_read(addr + size, 2) == b'OK'
        aa, bb = x * x, y * y
        e = aa - bb
        assert decode(cpu.mem_read(point, 32)) % P == aa * bb % P
        assert decode(cpu.mem_read(point + 32, 32)) % P == e * (aa + k * e) % P
    assert len(traces) == 1, 'doubling has input-dependent traces'
    count = len(boundaries) + len(pairs)
    print(f'# doubling: {count} identical traces, {traces.pop()[0]} instructions')
    return count


def check_exact_half(machine, operation, a, b=None):
    # Both kernels take eight low-first limbs and write the exact product
    # most significant word first, before field reduction.
    left, right, output = 0x101002, 0x102002, 0x103002
    cpu = machine.cpu
    left_bytes = b'OK' + encode(a)[:16] + b'OK'
    cpu.mem_write(left - 2, left_bytes)
    cpu.mem_write(output - 2, b'OK' + b'\xa5' * 32 + b'OK')
    if b is None:
        args = (output, left)
        expected = a * a
    else:
        right_bytes = b'OK' + encode(b)[:16] + b'OK'
        cpu.mem_write(right - 2, right_bytes)
        args = (output, left, right)
        expected = a * b
    _, trace = machine.invoke(operation, args, True)
    assert cpu.mem_read(output - 2, 36) == b'OK' + expected.to_bytes(32, 'big') + b'OK', (a, b)
    assert cpu.mem_read(left - 2, 20) == left_bytes
    if b is not None:
        assert cpu.mem_read(right - 2, 20) == right_bytes
    return trace


def check_half_products(machine):
    quarter = 1 << 64
    limit = quarter * quarter
    edges = (0, 1, quarter - 1, quarter, quarter + 1,
             (quarter - 1) * quarter, limit - 2, limit - 1)
    rng = random.Random(68128)
    pairs = list(itertools.product(edges, repeat=2))
    # Isolate each word in both 64-bit rows, including both orders of
    # each complementary pair and the borrow between the packed columns.
    words = [0xffff << (16 * i) for i in range(8)]
    pairs.extend(itertools.product(words, repeat=2))
    pairs.extend((rng.randrange(limit), rng.randrange(limit)) for _ in range(128))
    traces = {check_exact_half(machine, 'MultiplyHalf', a, b) for a, b in pairs}
    assert len(traces) == 1, 'half multiply has input-dependent traces'

    # Isolate each square and cross term, also across the 64-bit split.
    # The dense edge cases carry between consecutive columns and quarters.
    squares = [*edges, *(a | b for a, b in itertools.combinations_with_replacement(words, 2)),
               *(rng.randrange(limit) for _ in range(128))]
    traces = {check_exact_half(machine, 'SquareHalf', a) for a in squares}
    assert len(traces) == 1, 'half square has input-dependent traces'
    print(f'# {len(pairs)} exact half products and {len(squares)} exact half squares with fixed traces')
    return len(pairs) + len(squares)


def check_private_products(machine):
    # Check the shared kernel before reduction can hide a bad carry.
    # Include dense columns and calls with the same pointer for both inputs.
    left, right, product = 0x101002, 0x102002, 0x103002
    cpu = machine.cpu
    rng = random.Random(680641)
    count = 6000
    for i in range(count):
        a, b = rng.getrandbits(256), rng.getrandbits(256)
        if i % 4 == 0:
            a |= int('fffeffff' * 8, 16)
        elif i % 4 == 1:
            b |= int('fffffefe' * 8, 16)
        elif i % 4 == 2:
            b = a
        cpu.mem_write(left, encode(a))
        cpu.mem_write(right, encode(b))
        cpu.mem_write(product - 2, b'OK' + bytes(64) + b'OK')
        args = (product, left, left if i % 4 == 2 else right)
        machine.invoke('PalmMultiplyPrivate256', args, False)
        assert cpu.mem_read(product - 2, 68) == b'OK' + (a * b).to_bytes(64, 'big') + b'OK'
        assert cpu.mem_read(left, 32) == encode(a) and cpu.mem_read(right, 32) == encode(b)
        # The specialized squaring path subtracts the middle product.
        # Check its full 512 bits before reduction can hide a missed borrow.
        cpu.mem_write(product - 2, b'OK' + b'\xa5' * 64 + b'OK')
        machine.invoke('PalmSquarePrivate256', (product, left), False)
        assert cpu.mem_read(product - 2, 68) == b'OK' + (a * a).to_bytes(64, 'big') + b'OK'
        assert cpu.mem_read(left, 32) == encode(a)
    print(f'# {count} exact private products and {count} squares passed')
    return 2 * count


def check_reduction(machine):
    # The first column folded is the top one. Exercise all possible
    # quotients and the residues on either side of each 2^15 boundary.
    # The remaining 15 columns can propagate the maximum carry of 39.
    source, output = 0x101002, 0x102002
    low_mask = (1 << 240) - 1
    cases = set()
    for q in range(79):
        for offset in (-1, 0, 1):
            top = (q << 15) + offset
            if 0 <= top <= 39 * 0xffff:
                high_word = min(0xffff, top // 38)
                low_word = top - 38 * high_word
                for rest in (0, low_mask):
                    high = (high_word << 240) | rest
                    low = (low_word << 240) | rest
                    cases.add((high << 256) | low)
    rng = random.Random(68512)
    cases.add((1 << 512) - 1)
    cases.update(rng.getrandbits(512) for _ in range(128))
    traces = set()
    for value in sorted(cases):
        raw = b'OK' + value.to_bytes(64, 'big') + b'OK'
        machine.cpu.mem_write(source - 2, raw)
        machine.cpu.mem_write(output - 2, b'OK' + b'\xa5' * 32 + b'OK')
        _, trace = machine.invoke('ReduceProduct', (output, source), True)
        traces.add(trace)
        data = machine.cpu.mem_read(output - 2, 36)
        assert data[:2] == data[-2:] == b'OK'
        assert machine.cpu.mem_read(source - 2, 68) == raw
        result = decode(data[2:-2])
        assert result % P == value % P and result >> 240 <= 0x8026, hex(value)
    assert len(traces) == 1, 'field reduction has input-dependent traces'
    print(f'# {len(cases)} full-width reductions with fixed traces')
    return len(cases)


def check_balanced_multipliers(machine):
    # Instruction/address traces alone cannot see operand-dependent MULU timing.
    # Read actual source registers in the private products and constant rows.
    data_regs = [getattr(m68k_const, f'UC_M68K_REG_D{i}') for i in range(8)]
    rng = random.Random(68008)

    def record(cpu, pc, size, _):
        opcode = int.from_bytes(cpu.mem_read(pc, 2), 'big')
        if (opcode & 0xf1c0) == 0xc0c0:  # MULU.W <ea>,Dn
            assert (opcode & 0x38) == 0, 'expected a data-register source'
            sources.append(cpu.reg_read(data_regs[opcode & 7]) & 0xffff)

    # Both private kernels split twice. Each of the nine 4-limb products
    # uses 16 word multiplies, or ten when symmetry combines cross terms.
    alternating = int('ffff0000' * 8, 16)
    fixtures = ((0, 0), (LIMIT - 1, LIMIT - 1), (alternating, (LIMIT - 1) ^ alternating),
                (rng.randrange(LIMIT), rng.randrange(LIMIT)))
    for operation, expected_count in (('multiply', 9 * 16), ('square', 9 * 10)):
        sources = []
        machine.cpu.ctl_flush_tb()
        hook = machine.cpu.hook_add(UC_HOOK_CODE, record)
        try:
            for a, b in fixtures:
                sources.clear()
                check(machine, operation, a, b if operation == 'multiply' else None)
                # Fold the top column at bit 255, then the 15 lower columns.
                assert sources[expected_count:] == [38, 19] + [38] * 15, (operation, len(sources))
                paired = sources[:expected_count]
                assert all((x ^ y) == 0xffff for x, y in zip(paired[::2], paired[1::2]))
        finally:
            machine.cpu.hook_del(hook)
            machine.cpu.ctl_flush_tb()
        print(f'# {operation}: {expected_count // 2} complementary MULU source pairs on all fixtures')

    # Restrict the hook to the fused row, excluding nested field calls.
    a24 = machine.symbols.get('FieldMultiplyAddA24', machine.symbols['DoubleFromSumDifference'])
    end = min(addr for addr in machine.symbols.values() if addr > a24)
    sources = []
    hook = machine.cpu.hook_add(UC_HOOK_CODE, record, begin=a24, end=end - 1)
    try:
        machine.invoke('DoubleFromSumDifference', (0x101002, 0x102002, 0x103002), False)
    finally:
        machine.cpu.hook_del(hook)
        machine.cpu.ctl_flush_tb()
    assert sources == [56129] * 16
    print('# Field reduction and doubling used constant MULU sources')


def check_peer_multiplier_sources(machine):
    # MULU time on a 68000 depends on the source word. Check that the
    # three public Comba calls use only the peer and its half difference.
    kernel = machine.symbols.get('PalmCombaMultiplyPublic8')
    if kernel is None:
        return
    # The Comba columns visit i+j in increasing order, then increasing i.
    def sources(half):
        words = [(half >> (16 * i)) & 0xffff for i in range(8)]
        return [words[col - i] for col in range(15)
                for i in range(max(0, col - 7), min(7, col) + 1)]

    peer = random.Random(68256).randrange(LIMIT)
    low, high = peer % (1 << 128), peer >> 128
    expected = sources(low) + sources(high) + sources(abs(low - high))
    data = [getattr(m68k_const, f'UC_M68K_REG_D{i}') for i in range(8)]
    addr = [getattr(m68k_const, f'UC_M68K_REG_A{i}') for i in range(8)]
    observed = []

    def record(cpu, pc, size, _):
        opcode = int.from_bytes(cpu.mem_read(pc, 2), 'big')
        if opcode & 0xf1c0 != 0xc0c0:
            return
        mode, reg = (opcode >> 3) & 7, opcode & 7
        if mode == 0:
            observed.append(cpu.reg_read(data[reg]) & 0xffff)
        else:
            assert mode in (2, 5)
            offset = int.from_bytes(cpu.mem_read(pc + 2, 2), 'big', signed=True) if mode == 5 else 0
            observed.append(int.from_bytes(cpu.mem_read(cpu.reg_read(addr[reg]) + offset, 2), 'big'))

    # Restrict the hook to the public kernel. The reduction also has MULUs.
    end = min(a for a in machine.symbols.values() if a > kernel)
    machine.cpu.ctl_flush_tb()
    hook = machine.cpu.hook_add(UC_HOOK_CODE, record, begin=kernel, end=end - 1)
    try:
        for secret in (0, LIMIT - 1, peer ^ (LIMIT - 1)):
            observed.clear()
            check(machine, 'peer_multiply', secret, peer)
            assert observed == expected
    finally:
        machine.cpu.hook_del(hook)
        machine.cpu.ctl_flush_tb()
    print('# All 192 peer-product MULU sources matched the public coefficients')


def check_signed_comb(machine, vectors):
    out, scalar, scale = (0x101002 + i * 256 for i in range(3))
    rng = random.Random(25519)
    for i, private in enumerate(vectors['comb_scalars']()):
        blind = (1, P - 1, rng.randrange(1, P))[i % 3].to_bytes(32, 'little')
        machine.cpu.mem_write(scalar, private)
        machine.cpu.mem_write(scale, blind)
        machine.cpu.mem_write(out - 2, b'OK' + b'\xa5' * 32 + b'OK')
        machine.invoke('PalmTlsX25519FixedBase', (out, scalar, scale), False)
        assert machine.cpu.mem_read(out - 2, 36) == b'OK' + vectors['reference'](private) + b'OK', i
        assert machine.cpu.mem_read(scalar, 32) == private
        assert machine.cpu.mem_read(scale, 32) == blind
    print('# Signed comb digits and scalar carry boundaries passed')


def check_clamped_tail(machine, vectors):
    out, scalar, peer, scale, mask = (0x101002 + i * 256 for i in range(5))
    for private, public, expected in vectors['AGREEMENT_VECTORS']:
        machine.cpu.mem_write(peer, public)
        for mask_byte in (0, 8, 0xff):
            # Flip the ignored scalar bits and vary the bit-3 swap mask
            # independently of bit 3 of the scalar.
            machine.cpu.mem_write(scalar, bytes([private[0] ^ 7]) + private[1:])
            machine.cpu.mem_write(scale, (mask_byte + 1).to_bytes(32, 'little'))
            machine.cpu.mem_write(mask, bytes([mask_byte]) * 32)
            status, _ = machine.invoke('PalmTlsX25519Agree', (out, scalar, peer, scale, mask), False)
            assert status & 0xff and machine.cpu.mem_read(out, 32) == expected
    print('# RFC 7748 agreements passed with three masks at the clamped tail')


def verify(machine):
    if OPERATIONS['peer_multiply'] not in machine.symbols:
        print('# peer_multiply counts cover the linked product and reduction calls')
    half = 1 << 128
    edges = (0, 1, 2, 0xffff, half - 1, half, half + 1, 2 * half - 1,
             (half - 1) * half, P - 1, P, P + 1, 1 << 255, LIMIT - 1)
    rng = random.Random(6825519)
    edge_pairs = list(itertools.product(edges, repeat=2))
    products = edge_pairs + [(rng.randrange(LIMIT), rng.randrange(LIMIT)) for _ in range(256)]
    # Isolate every diagonal and cross term, including the products paired
    # separately in the falling columns. Full limbs also exercise carries.
    limbs = [0xffff << (16 * i) for i in range(16)]
    squares = (*edges, *(a | b for a, b in itertools.combinations_with_replacement(limbs, 2)),
               *(rng.randrange(LIMIT) for _ in range(256)))
    cases = check_half_products(machine) + check_private_products(machine)
    cases += check_reduction(machine) + check_doubling(machine, products)
    for operation in OPERATIONS:
        if operation == 'square':
            fixtures = [(a, None) for a in squares]
            overlap = [(a, None) for a in edges]
            aliases = ('left',)
        else:
            fixtures = products
            overlap = edge_pairs
            aliases = ('left', 'right')
        for a, b in overlap:
            for alias in aliases:
                check(machine, operation, a, b, alias=alias)
        traces = {check(machine, operation, a, b, trace=True) for a, b in fixtures}
        cases += len(fixtures) + len(overlap) * len(aliases)
        assert len(traces) == 1, f'{operation} has input-dependent traces'
        instructions, accesses, _ = traces.pop()
        print(f'# {operation}: {len(fixtures)} identical traces, '
              f'{instructions} instructions and {accesses} data accesses')
    # The ladder's a24 product can supply a two-word correction. Check
    # both the result and the carry across the 256-bit boundary.
    addr = 0x101002
    for adjustment in (0, 19, 38, 1444, 0xffff, 0x10000, 121665 * 38):
        for a in (0, 0xffff, LIMIT - 1 - adjustment, LIMIT - 1):
            machine.cpu.mem_write(addr - 2, b'OK' + encode(a) + b'OK')
            carry, _ = machine.invoke('AddWord', (addr, adjustment), False)
            assert carry == (a + adjustment) >> 256
            assert machine.cpu.mem_read(addr - 2, WORDS.size + 4) == b'OK' + encode(a + adjustment) + b'OK'
            cases += 1
    # A zero low word propagates the borrow into each successive longword.
    # At bit 256 the input wraps to zero and the final borrow must be set.
    for bit in range(32, 257, 32):
        a = (1 << bit) % LIMIT
        for adjustment in (0, 37, 38):
            machine.cpu.mem_write(addr - 2, b'OK' + encode(a) + b'OK')
            frame = struct.pack('>IH', addr, adjustment)
            borrow, _ = machine.invoke('SubtractWord', frame, False)
            assert borrow == int(a < adjustment)
            assert machine.cpu.mem_read(addr - 2, WORDS.size + 4) == b'OK' + encode(a - adjustment) + b'OK'
            cases += 1
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--baseline', type=Path, help='compare instructions on 32 shared fixtures')
    args = parser.parse_args()
    candidate = M68k(args.elf, args.nm)
    print(f'# {verify(candidate)} linked field cases passed')
    check_balanced_multipliers(candidate)
    check_peer_multiplier_sources(candidate)
    vectors = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'bench/check-x25519-68k.py'))
    check_signed_comb(candidate, vectors)
    check_clamped_tail(candidate, vectors)
    if args.baseline:
        baseline = M68k(args.baseline, args.nm)
        rng = random.Random(68255)
        pairs = [(rng.randrange(LIMIT), rng.randrange(LIMIT)) for _ in range(32)]
        print('variant,operation,median_instructions,min_instructions,max_instructions')
        for label, machine in (('baseline', baseline), ('candidate', candidate)):
            for operation in OPERATIONS:
                counts = [check(machine, operation, a, None if operation == 'square' else b,
                                trace=True)[0] for a, b in pairs]
                print(f'{label},{operation},{statistics.median(counts):g},{min(counts)},{max(counts)}')


if __name__ == '__main__':
    main()
