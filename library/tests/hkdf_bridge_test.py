#!/usr/bin/env python3
"""Check handshake hashes, HMAC and HKDF across the Palm bridge."""
import ctypes
import hashlib
import hmac
import os
from pathlib import Path
import shlex
import struct
import subprocess
import tempfile

from crypto_oracle_test import HEADER, LEFT, OUTPUT, REQUEST_SIZE, RIGHT, SUCCESS, request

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
static Boolean gArmletEnabled, gSha512Enabled, gHmacSha256Enabled, gHmacSha384Enabled;
int calls, fail;
#define gArmletEntryP NULL
static UInt32 PceNativeCall(void *entry, void *data)
{
    calls++;
    if (fail) {
        memset(request.output, 0xee,
            request.command == PALM_TLS_ARMLET_COMMAND_SHA512_TRANSFORM ? 64 :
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
    gArmletEnabled = gHmacSha256Enabled;
    gSha512Enabled = gHmacSha384Enabled;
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

    # Finished and ticket binders overwrite the snapshot only on success.
    msg = ctypes.create_string_buffer(info[:size])
    for status in (1, 0):
        fail.value = status
        assert hkdf(key, size, msg, size, msg, size, 0) == -status
        expected = hmac.digest(key[:size], info[:size], f'sha{bits}')
        assert msg.raw == (info[:size] if status else expected) + b'\0'
        assert not any(request[HEADER:])

    label = lib.PalmTlsArmletExpandLabel
    label.argtypes = [ctypes.c_uint16] + [ctypes.c_void_p, ctypes.c_uint32] * 5
    protocol, name = b'tls13 ', b'c hs traffic'
    capacity = limit - 5 - len(protocol + name)
    for n in range(capacity + 1):
        for length in (1, 12, 16, size):
            # Exercise output overlapping the secret or context.
            secret = ctypes.create_string_buffer(key)
            context = ctypes.create_string_buffer(info)
            dst = secret if n % 2 else context
            before = dst.raw
            calls.value = 0
            assert label(size, dst, length, secret, key_size, protocol, len(protocol),
                         name, len(name), context if n else None, n) == 0
            message = (struct.pack('>HB', length, len(protocol + name)) +
                       protocol + name + bytes([n]) + info[:n] + b'\x01')
            mac = hmac.digest(key, message, f'sha{bits}')
            assert dst.raw == mac[:length] + before[length:]
            assert calls.value == 1 and not any(request[HEADER:])

    before = out.raw
    args = [size, out, size, key, key_size, protocol, len(protocol), name, len(name),
            info, capacity]
    calls.value = 0
    for index, invalid in ((0, 64), (1, None), (2, 0), (2, size + 1), (3, None),
                           (4, key_size + 1), (5, None), (6, 0xffffffff), (7, None),
                           (8, 0xffffffff), (9, None), (10, 0xffffffff), (10, capacity + 1)):
        bad = args.copy()
        bad[index] = invalid
        assert label(*bad) == -1 and not any(request[HEADER:])
    assert calls.value == 0 and out.raw == before
    fail.value = 1
    assert label(*args) == -1 and calls.value == 1
    assert out.raw == before and not any(request[HEADER:])
    lib.enable()
    fail.value = 0
    assert label(*args) == -1 and calls.value == 0 and out.raw == before


def snapshots(lib, bits):
    lib.enable()
    snapshot = lib.PalmTlsArmletHashSnapshot
    snapshot.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                         ctypes.c_uint32, ctypes.c_uint16, ctypes.c_void_p]
    calls = ctypes.c_int.in_dll(lib, 'calls')
    fail = ctypes.c_int.in_dll(lib, 'fail')
    scratch = (ctypes.c_ubyte * REQUEST_SIZE).in_dll(lib, 'request')
    size = bits // 8
    block = 64 if bits == 256 else 128
    iv = bytes.fromhex(
        '6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19'
        if bits == 256 else
        'cbbb9d5dc1059ed8 629a292a367cd507 9159015a3070dd17 152fecd8f70e5939 '
        '67332667ffc00b31 8eb44a8768581511 db0c2e0d64f98fa7 47b5481dbefa4fa4')
    tail = bytes(range(block))
    out = ctypes.create_string_buffer(52)
    dst = ctypes.addressof(out) + 1
    for prefix in (b'', tail * 3):
        state = iv
        if prefix:
            # Obtain a non-initial chaining state from the real ARMlet.
            data = request(2 if bits == 256 else 14)
            data[2] = len(prefix) // block
            data[LEFT:LEFT + len(iv)] = iv
            data[RIGHT:RIGHT + len(prefix)] = prefix
            buf = (ctypes.c_ubyte * len(data)).from_buffer(data)
            assert lib.PalmTlsArmletEntry(None, buf, None) == SUCCESS
            state = bytes(data[OUTPUT:OUTPUT + len(iv)])
        for n in range(block):
            calls.value = 0
            assert snapshot(state, tail, n, len(prefix) + n, size, dst) == 0
            expected = hashlib.new(f'sha{bits}', prefix + tail[:n]).digest()
            assert out.raw == b'\0' + expected + bytes(len(out) - size - 1)
            assert calls.value == 1 and not any(scratch[HEADER:])

    before = out.raw
    calls.value = 0
    for n, total in ((1, 2), (block, block), (0, 0x20000000), (block - 1, 0xffffffff)):
        assert snapshot(iv, tail, n, total, size, dst) == -1
    assert snapshot(iv, tail, 0, 0, 64, dst) == -1 and calls.value == 0
    fail.value = 1
    assert snapshot(iv, tail, block - 1, 0x1fffffff, size, dst) == -1
    assert calls.value == 1 and out.raw == before and not any(scratch[HEADER:])
    lib.enable()
    fail.value = 0
    assert snapshot(iv, tail, 0, 0, size, dst) == -1 and calls.value == 0


with tempfile.TemporaryDirectory() as directory:
    unit = Path(directory) / 'bridge.c'
    unit.write_text(preamble +
                    section('typedef struct PalmTlsArmletMultiplyRequest', 'typedef char PalmTlsArmletDigit') +
                    runtime + section('static Boolean RunHmacKnownAnswer', '#endif') + init +
                    section('static void PutRequest32', '\n/*') +
                    section('int PalmTlsArmletHashSnapshot', '#endif'))
    binary = unit.with_suffix('.so')
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-O2', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror',
        '-DPALM_ARMLET_HOST_TEST', '-I' + str(root / 'arm'), '-I' + str(root / 'build/generated'),
        str(unit), str(root / 'arm/multiply.c'), '-o', str(binary)], check=True)
    library = ctypes.CDLL(str(binary))
    check(library, 256, 64, 119)
    check(library, 384, 128, 111)
    snapshots(library, 256)
    snapshots(library, 384)
print('SHA-256 and SHA-384 snapshots, Finished, HKDF labels, fallback and cleanup passed')
