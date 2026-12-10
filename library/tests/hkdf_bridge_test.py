#!/usr/bin/env python3
"""Check HKDF truncation, aliasing, fallback and cleanup across the Palm bridge."""
import ctypes
import hmac
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from crypto_oracle_test import HEADER, REQUEST_SIZE

root = Path(__file__).resolve().parents[1]
source = (root / 'src/tls_armlet.c').read_text()


def section(start, end):
    offset = source.index(start)
    return source[offset:source.index(end, offset)]


preamble = '''
#include <stdint.h>
#include <string.h>
#include "armlet_abi.h"
typedef uint8_t byte, UInt8, Boolean;
typedef uint16_t UInt16;
typedef uint32_t UInt32, word32;
#define false 0
#define MemMove memmove
#define MemCmp memcmp
#define MemSet(p, n, v) memset(p, v, n)
extern UInt32 PalmTlsArmletEntry(const void *, void *, void *);
'''

runtime = '''
PalmTlsArmletMultiplyRequest request;
static PalmTlsArmletMultiplyRequest *gRequestP = &request;
static Boolean gHmacSha256Enabled, gHmacSha384Enabled;
int calls, fail;
#define gArmletEntryP NULL
static UInt32 PceNativeCall(void *entry, void *data)
{
    calls++;
    if (fail) {
        memset(request.output, 0xee,
            request.command == PALM_TLS_ARMLET_COMMAND_HMAC_SHA384 ? 48 : 32);
        return PALM_TLS_ARMLET_ERROR;
    }
    return PalmTlsArmletEntry(entry, data, NULL);
}
'''

init = '''
void enable(void)
{
    gHmacSha256Enabled = RunHmacKnownAnswer(PALM_TLS_ARMLET_COMMAND_HMAC_SHA256);
    gHmacSha384Enabled = RunHmacKnownAnswer(PALM_TLS_ARMLET_COMMAND_HMAC_SHA384);
    memset(&request, 0, sizeof(request));
    calls = 0;
}
'''


def check(lib, bits, key_size, limit):
    hkdf = getattr(lib, f'PalmTlsArmletHkdfSha{bits}')
    hkdf.argtypes = [ctypes.c_void_p, ctypes.c_uint32] * 3 + [ctypes.c_int]
    calls = ctypes.c_int.in_dll(lib, 'calls')
    fail = ctypes.c_int.in_dll(lib, 'fail')
    request = (ctypes.c_ubyte * REQUEST_SIZE).in_dll(lib, 'request')
    key = bytes(range(key_size))
    info = bytes(range(limit))
    out = ctypes.create_string_buffer(b'\xa5' * 49)
    size = bits // 8
    fail.value = 1
    lib.enable()
    fail.value = 0
    assert hkdf(key, key_size, info, limit, out, size, 0) == -1 and calls.value == 0
    lib.enable()
    for k, n, length, expand in ((key_size + 1, 8, 12, 0), (key_size, limit, 12, 1),
                                 (1, 8, size + 1, 1), (1, 8, 0, 1), (1, 0xffffffff, 12, 1)):
        assert hkdf(key, k, info, n, out, length, expand) == -1
    assert calls.value == 0 and out[0] == b'\xa5'
    assert hkdf(None, 0, None, 0, out, size, 0) == 0
    assert out[:size] == hmac.digest(b'', b'', f'sha{bits}') and not any(request[HEADER:])
    calls.value = 0
    assert hkdf(key, key_size, info, limit, out, size, 0) == 0
    assert out[:size] == hmac.digest(key, info, f'sha{bits}') and out[size] == b'\xa5'
    assert calls.value == 1 and not any(request[HEADER:])

    # The expand counter occupies the last accepted message byte.
    alias = ctypes.create_string_buffer(info)
    assert hkdf(key, key_size, alias, limit - 1, alias, 12, 1) == 0
    assert alias[:12] == hmac.digest(key, info[:-1] + b'\x01', f'sha{bits}')[:12]
    assert alias[12:limit] == info[12:] and calls.value == 2 and not any(request[HEADER:])
    before = out.raw
    fail.value = 1
    assert hkdf(key, key_size, info, limit, out, size, 0) == -1
    assert out.raw == before and calls.value == 3 and not any(request[HEADER:])
    fail.value = 0


with tempfile.TemporaryDirectory() as directory:
    unit = Path(directory) / 'bridge.c'
    unit.write_text(preamble +
                    section('typedef struct PalmTlsArmletMultiplyRequest', 'typedef char PalmTlsArmletDigit') +
                    runtime + section('static Boolean RunHmacKnownAnswer', '#endif') + init +
                    section('static int HkdfHmac', '#endif'))
    binary = unit.with_suffix('.so')
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
        '-DPALM_ARMLET_HOST_TEST', '-I' + str(root / 'arm'), '-I' + str(root / 'build/generated'),
        str(unit), str(root / 'arm/multiply.c'), '-o', str(binary)], check=True)
    library = ctypes.CDLL(str(binary))
    check(library, 256, 64, 119)
    check(library, 384, 128, 111)
print('SHA-256 and SHA-384 HKDF bridge limits, aliasing, counter, truncation and cleanup passed')
