#!/usr/bin/env python3
"""Check the Palm RSA-65537 bridge, lazy self-test and software fallback."""
import ctypes as ct
import os
from pathlib import Path
import random
import shlex
import subprocess
import tempfile

from crypto_oracle_test import LEFT, RIGHT, OUTPUT, REQUEST_SIZE

root = Path(__file__).resolve().parents[1]
source = (root / 'src/tls_armlet.c').read_text()


def section(start, stop):
    offset = source.index(start)
    return source[offset:source.index(stop, offset)]


preamble = '''
#include <stdint.h>
#include <string.h>
#include "armlet_abi.h"
typedef uint8_t UInt8, Boolean;
typedef uint16_t UInt16, fp_digit;
typedef int16_t Int16;
typedef uint32_t UInt32;
typedef struct { Int16 used, sign; fp_digit dp[520]; } mp_int;
#define FP_ZPOS 0
#define FP_OKAY 0
#define FP_VAL (-3)
#define true 1
#define false 0
#define MemMove memmove
#define MemCmp memcmp
#define MemSet(p,n,v) memset(p,v,n)
extern UInt32 PalmTlsArmletEntry(const void *, void *, void *);
'''

runtime = '''
PalmTlsArmletMultiplyRequest request, seen[2];
PalmTlsArmletMultiplyRequest *gRequestP = &request;
void *gArmletEntryP = (void *)1;
Boolean gArmletEnabled = true;
UInt8 gRsa65537Status;
int calls, fault;

static UInt32 PceNativeCall(void *entry, PalmTlsArmletMultiplyRequest *r)
{
    int index = calls++;
    if (index >= 2) return PALM_TLS_ARMLET_ERROR;
    UInt32 used = PalmTlsArmletEntry(entry, r, NULL);
    seen[index] = *r;
    if (fault == 1) r->output[0] ^= 1;
    if (fault == 2) {
        memset(r->output, 0xee, sizeof(r->output));
        return PALM_TLS_ARMLET_ERROR;
    }
    if (fault == 3) return 2U * r->leftUsed + 1U;
    return used;
}
'''


class Integer(ct.Structure):
    _fields_ = [('used', ct.c_int16), ('sign', ct.c_int16), ('dp', ct.c_uint16 * 520)]


def digits(number):
    return b''.join(((number >> i) & 65535).to_bytes(2, 'big')
                    for i in range(0, number.bit_length(), 16))


def integer(number):
    # The bridge copies Palm dp bytes verbatim. Poison inactive digits to
    # expose any padding that depends on the caller's unused storage.
    value = Integer()
    raw = digits(number)
    value.used = len(raw) // 2
    ct.memset(value.dp, 0xa5, ct.sizeof(value.dp))
    ct.memmove(value.dp, raw, len(raw))
    return value


def check_conversion(lib):
    # Check the residue directly, before exponentiation can hide an error.
    convert = lib.PalmTlsArmletRsaToMontgomery
    ptr = ct.POINTER(ct.c_uint32)
    convert.argtypes = [ptr, ptr, ptr, ct.c_uint32, ptr]
    convert.restype = None
    rng = random.Random(0x525341)
    for words in (64, 96, 128):
        radix = 1 << (32 * words)
        unit = radix >> 64
        moduli = [radix // 2 + 1, radix - 1, radix - unit - 1, radix - unit + 1]
        moduli.extend(rng.randrange(radix // 2, radix) | 1 for _ in range(64))

        def limbs(value):
            return (ct.c_uint32 * words)(*((value >> (32 * i)) & 0xffffffff
                                            for i in range(words)))

        for m in moduli:
            for x in (0, 1, m - 1, m // 2, pow(radix, -1, m), rng.randrange(m)):
                base, modulus = limbs(x), limbs(m)
                result = (ct.c_uint32 * words)()
                scratch = (ct.c_uint32 * (2 * words + 2))()
                scratch[0] = scratch[-1] = 0xa55a5aa5
                convert(result, base, modulus, words, ct.cast(ct.byref(scratch, 4), ptr))
                assert result[:] == limbs(x * radix % m)[:], (words, x, m)
                assert base[:] == limbs(x)[:] and modulus[:] == limbs(m)[:]
                assert scratch[0] == scratch[-1] == 0xa55a5aa5


def check(lib):
    invoke = lib.PalmTlsArmletRsaPublic65537
    invoke.argtypes = [ct.POINTER(Integer)] * 3
    calls = ct.c_int.in_dll(lib, 'calls')
    fault = ct.c_int.in_dll(lib, 'fault')
    status = ct.c_uint8.in_dll(lib, 'gRsa65537Status')
    request = (ct.c_ubyte * REQUEST_SIZE).in_dll(lib, 'request')
    seen = ((ct.c_ubyte * REQUEST_SIZE) * 2).in_dll(lib, 'seen')
    e = Integer(2, 0, (1, 1))  # The bridge inspects these as host integers.
    x = integer(0x123456)
    # Modulus end digits 0xeded and 0xffff have the same representation
    # on either endian host, so both host checks and the Palm bytes agree.
    n = integer((1 << 2048) - 0x1213)

    def reject(value=x, exponent=e, modulus=n, expected_calls=0):
        args = value, exponent, modulus
        before = [bytes(arg) for arg in args if arg is not None]
        calls.value = 0
        assert invoke(*args) != 0 and calls.value == expected_calls
        assert before == [bytes(arg) for arg in args if arg is not None]

    for name, kind in [('gArmletEnabled', ct.c_uint8), ('gArmletEntryP', ct.c_void_p),
                       ('gRequestP', ct.c_void_p)]:
        flag = kind.in_dll(lib, name)
        saved = flag.value
        flag.value = 0
        reject()
        flag.value = saved
    reject(value=None)
    reject(exponent=None)
    reject(modulus=None)
    reject(value=e)
    reject(value=n)
    for arg in x, e, n:
        arg.sign = 1
        reject()
        arg.sign = 0
    for exponent in [Integer(1, 0, (1,)), Integer(2, 0, (3, 1)),
                     Integer(2, 0, (1, 2)), Integer(3, 0, (1, 1, 1))]:
        reject(exponent=exponent)
    for obj, sizes in [(n, (-1, 0, 24, 127, 129, 191, 193, 255, 257)), (x, (-1, 129))]:
        saved = obj.used
        for size in sizes:
            obj.used = size
            reject()
        obj.used = saved
    for index, digit in [(0, 0xeeee), (n.used - 1, 0x7f7f)]:
        saved = n.dp[index]
        n.dp[index] = digit
        reject()
        n.dp[index] = saved
    assert status.value == 0

    # A wrong result or return length disables the path without retrying.
    for failure in (1, 2, 3):
        fault.value = failure
        status.value = 0
        reject(expected_calls=1)
        assert status.value == 2
        reject()
    fault.value = status.value = 0

    def check_call(index, base, modulus):
        data = bytes(seen[index])
        width = modulus.bit_length() // 8
        assert data[:LEFT] == bytes((1, width // 4, 0, 20))
        assert data[LEFT:LEFT + width] == digits(base).ljust(width, b'\0')
        assert data[RIGHT:RIGHT + width] == digits(modulus)
        expected = digits(pow(base, 65537, modulus))
        assert data[OUTPUT:OUTPUT + len(expected)] == expected
        return expected

    # The 3072-bit case shrinks from 65 digits to one, checking stale tails.
    for index, (base, modulus) in enumerate([
            (0x123456, (1 << 2048) - 0x1213),
            (1 << 1025, (1 << 3072) - 1),
            ((1 << 4095) + 17, (1 << 4096) - 0x1213),
            (0, (1 << 2048) - 0x1213)]):
        value, mod = integer(base), integer(modulus)
        old, key = bytes(value.dp), (bytes(e), bytes(mod))
        ct.memset(request, 0xa5, REQUEST_SIZE)
        calls.value = 0
        assert invoke(value, e, mod) == 0 and status.value == 1
        assert calls.value == (2 if index == 0 else 1)
        if index == 0:
            check_call(0, 2, (1 << 2048) - 159)
        result = check_call(calls.value - 1, base, modulus)
        end = max(len(digits(base)), len(result))
        assert value.used == len(result) // 2 and value.sign == 0
        assert bytes(value.dp) == result.ljust(end, b'\0') + old[end:]
        assert (bytes(e), bytes(mod)) == key

    # A native range rejection also has to preserve the original integer.
    reject(value=integer((1 << 2048) - 0x1213), expected_calls=1)
    for failure in (2, 3):
        fault.value = failure
        status.value = 1
        reject(expected_calls=1)


with tempfile.TemporaryDirectory() as directory:
    unit = Path(directory) / 'bridge.c'
    unit.write_text(preamble +
                    section('typedef struct PalmTlsArmletMultiplyRequest', 'typedef char PalmTlsArmletDigit') +
                    runtime + section('#ifdef PALM_WOLFSSL_BROWSER\n#define PALM_TLS_RSA_BRIDGE',
                                      '#endif /* PALM_WOLFSSL_RSA4096'))
    binary = unit.with_suffix('.so')
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
        '-DPALM_ARMLET_HOST_TEST', '-I' + str(root / 'arm'), '-I' + str(root / 'build/generated'),
        str(unit), str(root / 'arm/multiply.c'), '-o', str(binary)], check=True)
    lib = ct.CDLL(str(binary))
    check_conversion(lib)
    check(lib)
print('RSA-65537 conversion, bridge self-test, operand checks, padding and fallback passed')
