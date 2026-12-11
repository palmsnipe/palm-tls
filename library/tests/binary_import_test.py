#!/usr/bin/env python3
"""Compare the ARM-profile TFM binary importer with generic TFM and Python."""
import argparse
import ctypes as ct
from pathlib import Path
import random
import tempfile

from hex_import_test import SETTINGS, build_tfm


WRAPPER = '''
#include <string.h>
#ifdef PALM_WOLFSSL_ARMLET_MATH
int PalmTlsArmletMultiply(fp_int* a, fp_int* b, fp_int* c) { abort(); }
#endif
int invalid_status(void) { return FP_VAL; }
int binary_test(const unsigned char* in, int length, fp_digit* digits, int* used, int* sign)
{
    struct { uint32_t before[4]; fp_int n; uint32_t after[4]; } guarded;
    memset(&guarded, 0xa5, sizeof(guarded));
    int status = mp_read_unsigned_bin(&guarded.n, in, length);
    for (int i = 0; i < 4; ++i)
        if (guarded.before[i] != 0xa5a5a5a5U || guarded.after[i] != 0xa5a5a5a5U)
            abort();
    *used = guarded.n.used;
    *sign = guarded.n.sign;
    memcpy(digits, guarded.n.dp, sizeof(guarded.n.dp));
    return status;
}
'''


def cases(limit):
    rng = random.Random(0x50414c4d)
    for length in (-32768, -1, 0):
        yield None, length
    yield b'', 0
    sizes = set(range(1, 66))
    for width in (96, 128, 256, 384, 512, limit):
        sizes.update(range(width - 2, width + 3))
    for size in sorted(sizes):
        for data in (bytes(size), b'\xff' * size, b'\x80' + bytes(size - 1),
                     b'\0' + rng.randbytes(size - 1), rng.randbytes(size)):
            yield data, size
    # Truncation drops the prefix before the full-capacity check. Vary the
    # alignment of the retained suffix independently of the input pointer.
    for size in (limit, limit + 1, limit + 2, 2 * limit + 1, 32767):
        for first in (0, 1, 0x80, 0xff):
            data = rng.randbytes(size - limit) + bytes([first]) + rng.randbytes(limit - 2) + b'\xff'
            yield data, size
    for _ in range(128):
        size = rng.randrange(1, limit + 32)
        leading = rng.randrange(min(size, 32))
        yield bytes(leading) + rng.randbytes(size - leading), size


def oracle(data, length, capacity, invalid):
    limit = 2 * capacity
    raw = (data or b'')[-limit:]
    status = invalid if length < 0 else 0
    value = int.from_bytes(raw, 'big')
    if len(raw) == limit and raw[0]:
        # Generic fp_mul_2d shifts the prefix left, then reports a full
        # destination before the importer can OR in the final byte.
        status = invalid
        value &= ~255
    digits = tuple((value >> (16 * i)) & 65535 for i in range(capacity))
    return status, (value.bit_length() + 15) // 16, 0, digits


def check(source, root, bits):
    capacity = bits // 16 + 8
    settings = SETTINGS + f'#define FP_MAX_BITS {bits}\n'
    libraries = []
    for name, flags in [('generic', ''), ('arm', '#define PALM_WOLFSSL_ARMLET_MATH\n')]:
        lib = build_tfm(source, root / f'{bits}-{name}', settings + flags, WRAPPER)
        assert lib.hex_capacity() == capacity
        lib.binary_test.argtypes = [ct.c_void_p, ct.c_int, ct.POINTER(ct.c_uint16),
                                    ct.POINTER(ct.c_int), ct.POINTER(ct.c_int)]
        libraries.append(lib)
    invalid = libraries[0].invalid_status()
    assert invalid < 0 and invalid == libraries[1].invalid_status()
    count = 0
    for data, length in cases(capacity * 2):
        expected = oracle(data, length, capacity, invalid)
        for offset in (range(4) if data is not None else (0,)):
            raw = b'\xa5' * (16 + offset) + (data or b'') + b'\x5a' * 16
            storage = ct.create_string_buffer(raw, len(raw))
            pointer = ct.byref(storage, 16 + offset) if data is not None else None
            for lib in libraries:
                digits = (ct.c_uint16 * capacity)()
                used, sign = ct.c_int(), ct.c_int()
                status = lib.binary_test(pointer, length, digits, ct.byref(used), ct.byref(sign))
                actual = status, used.value, sign.value
                assert actual == expected[:3], (lib._name, length, offset, actual, expected[:3])
                assert tuple(digits) == expected[3], (lib._name, length, offset, 'digit mismatch')
                assert storage.raw == raw
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path,
                        default=Path(__file__).resolve().parents[2] / '.palm-tls/src/wolfssl')
    source = parser.parse_args().source.resolve()
    tfm = (source / 'wolfcrypt/src/tfm.c').read_text()
    start = tfm.index('int fp_read_unsigned_bin(')
    if 'PALM_WOLFSSL_ARMLET_MATH' not in tfm[start:tfm.index('int fp_to_unsigned_bin_at_pos(', start)]:
        raise RuntimeError('Missing Palm binary import patch. Run make bootstrap first.')
    with tempfile.TemporaryDirectory() as directory:
        total = sum(check(source, Path(directory), bits) for bits in (4096, 8192))
    print(f'16-bit TFM binary imports passed for FP_MAX_BITS 4096 and 8192: {total} cases')


if __name__ == '__main__':
    main()
