#!/usr/bin/env python3
"""Compare the Palm certificate hash bridge and ARMlet with hashlib."""
import ctypes as ct
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / 'src/tls_armlet.c').read_text()


def section(start, end='\n}\n'):
    offset = source.index(start)
    return source[offset:source.index(end, offset) + len(end)]


preamble = '''
#include <stdint.h>
#include <string.h>
#include "armlet_abi.h"
typedef uint8_t UInt8, Boolean;
typedef uint16_t UInt16;
typedef uint32_t UInt32;
#define true 1
#define false 0
#define MemMove memmove
#define MemSet(p, n, v) memset(p, v, n)
extern UInt32 PalmTlsArmletEntry(const void *, void *, void *);
'''

runtime = '''
static PalmTlsArmletMultiplyRequest request;
PalmTlsArmletMultiplyRequest *gRequestP = &request;
static void *gArmletEntryP = (void *)1;
static Boolean gArmletEnabled;
int calls, fail;

static UInt32 PceNativeCall(void *entry, PalmTlsArmletMultiplyRequest *r)
{
    calls++;
    if (fail) {
        memset(r->output, 0xee, 32);
        return PALM_TLS_ARMLET_ERROR;
    }
    return PalmTlsArmletEntry(entry, r, NULL);
}
'''

init = '''
void enable(void)
{
    gArmletEnabled = RunSha256KnownAnswer();
    memset(&request, 0xa5, sizeof(request));
    calls = 0;
}
'''


def check(lib):
    digest = lib.PalmTlsArmletCertHash
    digest.argtypes = [ct.c_void_p, ct.c_uint32, ct.c_void_p]
    calls = ct.c_int.in_dll(lib, 'calls')
    fail = ct.c_int.in_dll(lib, 'fail')
    buf = ct.create_string_buffer(bytes(range(256)) * 3)
    base = ct.addressof(buf)

    def reject(src, length, dst, expected_calls=0):
        before = buf.raw
        calls.value = 0
        assert digest(src, length, dst) == -1
        assert calls.value == expected_calls and buf.raw == before

    # A failed startup check disables dispatch. A later native failure
    # must also leave the caller's bytes available for software fallback.
    fail.value = 1
    lib.enable()
    fail.value = 0
    reject(base, 20, base + 600)
    lib.enable()
    request = ct.c_void_p.in_dll(lib, 'gRequestP')
    saved = request.value
    request.value = None
    reject(base, 20, base + 600)
    request.value = saved
    reject(None, 1, base + 600)
    reject(base, 20, None)
    for length in (504, 512, 65536, 0xffffffff):
        reject(base, length, base + 600)
    fail.value = 1
    reject(base, 503, base + 600, 1)
    reject(base + 3, 64, base + 3, 1)
    fail.value = 0

    def verify(src, length, dst):
        expected = bytearray(buf.raw)
        data = b'' if src is None else expected[src:src + length]
        expected[dst:dst + 32] = hashlib.sha256(data).digest()
        calls.value = 0
        assert digest(None if src is None else base + src, length, base + dst) == 0
        assert calls.value == 1 and buf.raw == expected, (src, length, dst)

    verify(None, 0, 601)
    # Exercise every padding boundary and reuse a nonzero request buffer.
    for length in range(504):
        for skew in range(4):
            verify(8 + skew, length, 600 + (3 - skew))
    for length in (20, 32, 55, 56, 64, 119, 120, 503):
        for offset in (-3, 0, 3):
            verify(9, length, 9 + offset)


with tempfile.TemporaryDirectory() as directory:
    unit = Path(directory) / 'bridge.c'
    unit.write_text(preamble +
                    section('typedef struct PalmTlsArmletMultiplyRequest', '} PalmTlsArmletMultiplyRequest;') +
                    runtime + section('static void InitSha256Request') +
                    section('static Boolean RunSha256KnownAnswer') + init +
                    section('static void PutRequest32') + section('int PalmTlsArmletCertHash('))
    binary = unit.with_suffix('.so')
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
        '-DPALM_ARMLET_HOST_TEST', '-I' + str(root / 'arm'), '-I' + str(root / 'build/generated'),
        str(unit), str(root / 'arm/multiply.c'), '-o', str(binary)], check=True)
    check(ct.CDLL(str(binary)))
print('Certificate SHA-256 bridge lengths 0..503, aliasing, alignment and fallback passed')
