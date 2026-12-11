#!/usr/bin/env python3
"""Compare 16-bit TFM magnitude exports, including overlaps and allocation failure."""
import argparse
import ctypes as ct
from pathlib import Path
import random
import tempfile

from hex_import_test import SETTINGS, build_tfm


WRAPPER = '''
#ifdef PALM_WOLFSSL_ARMLET_MATH
int PalmTlsArmletMultiply(fp_int* a, fp_int* b, fp_int* c) { abort(); }
#endif
static int allocations, releases, deny;
void* XMALLOC(size_t n, void* heap, int type)
{
    ++allocations;
    return deny ? NULL : malloc(n);
}
void XFREE(void* p, void* heap, int type)
{
    ++releases;
    free(p);
}
int invalid_status(void) { return FP_VAL; }
int memory_status(void) { return FP_MEM; }
int integer_size(void) { return sizeof(fp_int); }
int export_test(const fp_int* a, unsigned char* out, int fail, int* attempts)
{
    deny = fail;
    allocations = releases = 0;
    int status = fp_to_unsigned_bin(a, out);
    if (releases != (deny ? 0 : allocations)) abort();
    *attempts = allocations;
    return status;
}
'''


def cases(capacity):
    rng = random.Random(0x54464d)
    # Cover every possible length, varying the high byte and the sign.
    for size in range(1, 2 * capacity + 1):
        value = rng.getrandbits(8 * size - 1) | (1 << (8 * size - 1))
        yield value, (size + 1) // 2, rng.randrange(2), False

    # Exercise the exact overlap boundaries on both sides of dp, including
    # unaligned starts, redundant high zero digits, and negative zero.
    for sign in (0, 1):
        yield 0, 0, sign, True
        for used in (1, 2, 3, 16, 24, 128, capacity):
            odd = rng.getrandbits(16 * used - 9) | (1 << (16 * used - 9))
            for value in (0, 1, 0x100, (1 << (16 * used)) - 1, odd):
                yield value, used, sign, True


def check(source, root, bits):
    capacity = bits // 16 + 8

    class Integer(ct.Structure):
        _fields_ = [('used', ct.c_int), ('sign', ct.c_int), ('dp', ct.c_uint16 * capacity)]

    settings = SETTINGS + f'#define FP_MAX_BITS {bits}\n#define WOLFSSL_SMALL_STACK\n#define XMALLOC_USER\n'
    libraries = []
    for name, flags in [('generic', ''), ('arm', '#define PALM_WOLFSSL_ARMLET_MATH\n')]:
        lib = build_tfm(source, root / f'{bits}-{name}', settings + flags, WRAPPER)
        assert lib.hex_capacity() == capacity and lib.integer_size() == ct.sizeof(Integer)
        lib.export_test.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_int, ct.POINTER(ct.c_int)]
        libraries.append(lib)
    generic, arm = libraries

    # One guarded arena allows the output to overlap any part of the source.
    # The expected write is spliced into a snapshot, preserving all other bytes.
    start = 2 * capacity + 32
    dp = start + Integer.dp.offset
    arena = ct.create_string_buffer(dp + 4 * capacity + 32)
    number = Integer.from_buffer(arena, start)
    attempts = ct.c_int()

    def run(lib, before, offset, output, status, allocations, deny):
        arena.raw = before
        dest = dp + offset
        result = lib.export_test(ct.byref(arena, start), ct.byref(arena, dest), deny, ct.byref(attempts))
        context = lib._name, offset, len(output), deny
        assert result == status, (context, result, status)
        assert attempts.value == allocations, (context, attempts.value, allocations)
        assert arena.raw == before[:dest] + output + before[dest + len(output):], context

    count = 0
    for value, used, sign, aliases in cases(capacity):
        ct.memset(arena, 0xa5, len(arena))
        number.used, number.sign = used, sign
        for i in range(used):
            number.dp[i] = (value >> (16 * i)) & 65535
        before = arena.raw
        # Generic TFM writes one zero for a noncanonical zero with used > 0,
        # and nothing for used == 0 even when the inactive digits are stale.
        size = max(1, (value.bit_length() + 7) // 8) if used else 0
        output = value.to_bytes(size, 'big')
        width = 2 * used
        offsets = {2 * capacity + count % 4}
        if aliases:
            offsets.update((0, 1, -1, 3, -3, width - 1, 1 - width, width, -width))
        for offset in sorted(offsets):
            run(generic, before, offset, output, 0, 1, False)
            overlap = abs(offset) < width
            run(arm, before, offset, output, 0, int(overlap), not overlap)
            count += 1
        if aliases and width:
            for lib in libraries:
                run(lib, before, 0, b'', lib.memory_status(), 1, True)

    # Invalid counts are outside the generic routine's input contract.
    for used in (-1, capacity + 1):
        number.used = used
        run(arm, arena.raw, 0, b'', arm.invalid_status(), 0, True)
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path,
                        default=Path(__file__).resolve().parents[2] / '.palm-tls/src/wolfssl')
    source = parser.parse_args().source.resolve()
    with tempfile.TemporaryDirectory() as directory:
        total = sum(check(source, Path(directory), bits) for bits in (4096, 8192))
    print(f'16-bit TFM binary export, overlap and allocation checks passed: {total} cases')


if __name__ == '__main__':
    main()
