#!/usr/bin/env python3
"""Check the linked 68000 public double-scalar and projective comparison paths."""
import argparse
import random
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn.m68k_const import UC_M68K_REG_A0, UC_M68K_REG_D0

from crypto_oracle_test import G, N, P, add, multiply
from p256_fixed_68k_test import INTEGER
from p256_field_68k_test import encode
from p256_variable_68k_test import Agreement, B, INFINITY_ERROR, POINT_ERROR


def check_order_scalars(machine):
    """Check the two aliased TFM outputs against independent modular division."""
    rng = random.Random(68157)
    limit = 1 << 256
    vectors = [(e, r, s) for e in (0, 1, N - 1, N, N + 1, limit - 1)
               for r in (1, N - 1) for s in (1, 2, N - 2, N - 1)]
    # s = 2^(256-k) gives a scaled inverse 2^k. Exercise short products,
    # including TFM's distinct eight-word multiplication path.
    vectors.extend((1, 1, 1 << bit) for bit in range(1, 256))
    vectors.extend((rng.randrange(limit), rng.randrange(1, N), rng.randrange(1, N))
                   for _ in range(512))

    def call(e, r, s, order=N):
        for address, value in ((machine.SCALAR, e), (machine.R, r),
                               (machine.PEER_SCALAR, s), (machine.ORDER, order)):
            machine.field_input(address, value)
        machine.cpu.mem_write(machine.OUTPUT - 2, b'OK' + b'\xa5' * INTEGER.size + b'OK')
        status, _ = machine.invoke('PalmTlsP256VerifyScalars',
            (machine.SCALAR, machine.R, machine.PEER_SCALAR, machine.ORDER, machine.OUTPUT),
            False)
        assert not machine.allocations
        assert machine.field_output(machine.R) == r
        assert machine.field_output(machine.PEER_SCALAR) == s
        assert machine.field_output(machine.ORDER) == order
        assert machine.cpu.mem_read(machine.OUTPUT - 2, 2) == b'OK'
        assert machine.cpu.mem_read(machine.OUTPUT + INTEGER.size, 2) == b'OK'
        return status

    for e, r, s in vectors:
        assert call(e, r, s) == 0
        inverse = pow(s, -1, N)
        assert machine.field_output(machine.SCALAR) == e * inverse % N
        assert machine.field_output(machine.OUTPUT) == r * inverse % N

    invalid = [(1, 0, 1), (1, 1, 0), (1, N, 1), (1, 1, N), (1, limit, 1),
               (1, 1, limit), (limit, 1, 1), (1, 1, 1, P), (1, 1, 1, 3)]
    for args in invalid:
        assert call(*args) == (-98 & 65535)  # MP_VAL
        assert machine.field_output(machine.SCALAR) == args[0]
        assert machine.cpu.mem_read(machine.OUTPUT, INTEGER.size) == b'\xa5' * INTEGER.size
    # A scaled inverse of 2^112 selects the eight-word TFM path twice.
    # Reject an allocation failure in either aliased multiplication.
    for index in (1, 2):
        machine.fail_allocation = index
        assert call(1, 1, 1 << 144) == (-97 & 65535)  # MP_MEM
        assert machine.fail_allocation == 0
    print(f'{len(vectors)} P-256 scalar pairs, {len(invalid)} rejections and 2 allocation failures passed')


class Verifier(Agreement):
    PEER_SCALAR = 0x107002
    R = 0x107402
    fail_allocation = 0

    def allocate(self, cpu, address, size, data):
        if self.fail_allocation:
            self.fail_allocation -= 1
            if self.fail_allocation == 0:
                cpu.reg_write(UC_M68K_REG_A0, 0)
                cpu.reg_write(UC_M68K_REG_D0, 0)
                return
        super().allocate(cpu, address, size, data)

    def verify(self, left, peer, right, r, want, error=0):
        self.field_input(self.SCALAR, left)
        self.field_input(self.PEER_SCALAR, right)
        self.field_input(self.R, r)
        for i, coordinate in enumerate((*peer, 1)):
            self.field_input(self.POINT + i * INTEGER.size, coordinate)
        self.cpu.mem_write(self.OUTPUT, b'OK\x00\x02OK')
        status, _ = self.invoke('PalmTlsP256Verify',
            (self.SCALAR, self.POINT, self.PEER_SCALAR, self.R, self.ORDER,
             self.PRIME, self.SCRATCH, self.OUTPUT + 2), False)
        assert status == (error & 65535)
        assert self.cpu.mem_read(self.OUTPUT, 6) == b'OK' + bytes((0, int(want))) + b'OK'
        assert not self.allocations


def check_table_reuse(verifier):
    if 'gVerifyTables' in verifier.symbols:
        address, slots = verifier.symbols['gVerifyTables'], 2
    elif 'gVerifyTable' in verifier.symbols:
        address, slots = verifier.symbols['gVerifyTable'], 1
    else:
        return

    def expected_table(peer):
        bases = [peer]
        for _ in range(3):
            bases.append(multiply(1 << 64, bases[-1]))
        points = [multiply(odd, point) for odd in (1, 3, 5, 7) for point in bases]
        radix = 1 << 256
        return b''.join(encode(coord * radix % P) for point in points for coord in point)

    # A and B share X, while A and C share Y. The other X-coordinate
    # satisfies x_c^2 + x_a*x_c + x_a^2 = 3 on the same curve.
    a, b = G, (G[0], P - G[1])
    root = pow((12 - 3*a[0]**2) % P, (P + 1) // 4, P)
    c = ((root - a[0]) * pow(2, -1, P) % P, a[1])
    assert c[0] != a[0] and (c[1]**2 - c[0]**3 + 3*c[0] - B) % P == 0
    rng = random.Random(68193)
    others = [multiply(rng.randrange(1, N), G) for _ in range(4)]
    # A failed hit on B, a failed miss on C, and malformed points must
    # leave A most recent. Publishing C then evicts B.
    cases = [(a, True), (b, True), (a, True), (b, True), (a, True),
             (b, False), (c, False), ((a[0], 0), False), ((0, 0), False),
             (c, True), (a, True), (b, True), (a, True), (b, True)]
    cases.extend((peer, True) for peer in others)
    tables = {peer: expected_table(peer) for peer in (a, b, c, *others)}
    size = len(tables[a])
    assert verifier.cpu.mem_read(address, slots * size) == bytes(slots * size)
    recent = verifier.symbols.get('gRecentVerifyTable')
    cached = []  # Most recent successful signer first.
    builds = 0

    def count_build(cpu, pc, width, data):
        nonlocal builds
        builds += 1

    build = verifier.symbols['BuildVerifyTable']
    hook = verifier.cpu.hook_add(UC_HOOK_CODE, count_build, begin=build, end=build)
    try:
        for i, (peer, valid) in enumerate(cases):
            before = builds
            if peer in tables:
                left, right = 13 + i, (1 << 192) + 11 + 2 * i
                r = add(multiply(left, G), multiply(right, peer))[0] % N
                verifier.verify(left, peer, right, r if valid else r % (N - 1) + 1, valid)
                assert builds - before == int(peer not in cached), (i, 'unexpected table build')
            else:
                err = INFINITY_ERROR if peer == (0, 0) else POINT_ERROR
                verifier.verify(1, peer, 1, 1, False, err)
                assert builds == before, 'attempted to build a table for an invalid point'
            if valid:
                if peer in cached:
                    cached.remove(peer)
                cached.insert(0, peer)
                del cached[slots:]

            actual = [bytes(verifier.cpu.mem_read(address + slot * size, size)) for slot in range(slots)]
            want = [tables[key] for key in cached] + [bytes(size)] * (slots - len(cached))
            assert sorted(actual) == sorted(want), (i, 'unexpected table contents')
            if recent is not None:
                index = int.from_bytes(verifier.cpu.mem_read(recent, 2), 'big')
                assert index < slots and actual[index] == tables[cached[0]], (i, 'unexpected eviction order')
    finally:
        verifier.cpu.hook_del(hook)
        verifier.cpu.ctl_flush_tb()
    print(f'{slots}-entry verification cache: {len(cases)} checks, {builds} observed table builds')



def test_vectors(verifier):
    if 'PalmTlsP256VerifyScalars' in verifier.symbols:
        check_order_scalars(verifier)
    check_table_reuse(verifier)
    rng = random.Random(68067)
    minus_g = (G[0], P - G[1])
    vectors = [(1, G, 1),                     # Equal operands.
               (1, minus_g, 1),               # Cancellation to infinity.
               (129, minus_g, 128),           # Cancellation, then recovery.
               (0, G, 1), (1, G, 0), (0, G, 0),
               (N - 1, multiply(5, G), N - 1)]
    # Exercise each generator comb tooth and carry across each 64-bit peer part.
    for bit in (0, 1, 36, 37, 38, 63, 64, 74, 75, 111, 112, 127, 128,
                148, 149, 185, 186, 191, 192, 222, 223, 224, 255):
        vectors.append((1 << bit, G, 1 << bit))
    # Each odd nibble selects a positive or negative multiple. Exercise
    # windows spanning a limb boundary and a carry out of each part.
    words = [*range(1, 16, 2), (1 << 63) + 3, 9 << 60, (1 << 64) - 1]
    for boundary in (16, 32, 48):
        words.extend(9 << (boundary - offset) for offset in (1, 2, 3, 4))
    for part in range(4):
        for word in words:
            vectors.append((1, G, word << (64 * part)))
    for digit in range(1, 64, 2):
        vectors.extend([(digit, G, 0), (128 - digit, G, 0)])
    peer = multiply(7, G)
    for digit in range(1, 16, 2):
        vectors.extend([(0, peer, digit), (0, peer, 32 - digit)])
    # Choose affine points whose first doubling halves a known Montgomery
    # residue (x^2 - 1)*R. Include an odd residue where adding p fits and
    # one where the sum equals R and the carry is the only nonzero bit.
    radix = 1 << 256
    for residue in (2, 7, radix - P, P - 16):
        x_squared = (1 + residue * pow(radix, -1, P)) % P
        x = pow(x_squared, (P + 1) // 4, P)
        y_squared = (x**3 - 3*x + B) % P
        y = pow(y_squared, (P + 1) // 4, P)
        assert x*x % P == x_squared and y*y % P == y_squared
        vectors.append((0, (x, y), 2))
    vectors.extend((rng.randrange(1, N), multiply(rng.randrange(1, N), G),
                    rng.randrange(1, N)) for _ in range(24))
    for left, peer, right in vectors:
        result = add(multiply(left, G), multiply(right, peer))
        if result is None:
            verifier.verify(left, peer, right, 1, False)
        else:
            r = result[0] % N
            verifier.verify(left, peer, right, r, True)
            verifier.verify(left, peer, right, r % (N - 1) + 1, False)

    for x in range(N + 1, N + 100):
        square = (x**3 - 3*x + B) % P
        y = pow(square, (P + 1) // 4, P)
        if y*y % P == square:
            verifier.verify(0, (x, y), 1, x - N, True)
            break
    else:
        raise AssertionError('no valid r+n test point')
    verifier.verify(1, (1, 1), 1, 1, False, POINT_ERROR)
    verifier.verify(1, (0, 0), 1, 1, False, INFINITY_ERROR)
    print(f'{len(vectors)} linked double-scalar vectors and projective comparison edge cases passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    args = parser.parse_args()
    test_vectors(Verifier(args.elf, args.nm))


if __name__ == '__main__':
    main()
