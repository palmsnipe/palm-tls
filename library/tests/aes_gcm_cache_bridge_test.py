#!/usr/bin/env python3
"""Exercise the Palm key-slot lifecycle with the production bridge and native kernel."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / 'src/tls_armlet.c').read_text()


def section(start, stop):
    return source[source.index(start):source.index(stop, source.index(start))]


preamble = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "armlet_abi.h"
typedef uint8_t UInt8, byte, Boolean;
typedef uint16_t UInt16;
typedef int16_t Int16;
typedef uint32_t UInt32, word32;
typedef int Aes, ecc_point, NativeFuncType;
typedef void *DmOpenRef, *MemHandle;
#define true 1
#define false 0
#define BAD_STATE_E (-256)
#define AES_GCM_AUTH_E (-180)
#define PALM_TLS_MAX_CONCURRENT_SESSIONS 2
enum { palmTlsArmUnavailable, palmTlsArmSelfTestFailed };
#define MemMove memmove
#define MemSet(p, n, v) memset(p, v, n)
#define MemPtrFree(p) ((void)(p))
#define MemHandleUnlock(p) ((void)(p))
#define DmReleaseResource(p) ((void)(p))
#define DmCloseDatabase(p) ((void)(p))
void PalmTlsArmletAesGcmFree(Aes *);
extern UInt8 *PalmTlsArmletHostMemory;
extern UInt32 PalmTlsArmletEntry(const void *, void *, void *);
'''

runtime = r'''
/* Expose deliberately misaligned Palm allocations to the actual decoder. */
enum { STRIDE = PALM_TLS_ARMLET_GCM_CACHE_BYTES + 4 };
_Alignas(4) static byte heap[PALM_TLS_ARMLET_AES_KEY_SLOTS * STRIDE + 4];
static int occupied[PALM_TLS_ARMLET_AES_KEY_SLOTS], attempts, frees, denyAllocation;
static int calls, prepare, injectError;
static PalmTlsArmletMultiplyRequest request;
static byte key[32], tag[16], nonce[12];

static void *WolfPalmMalloc(unsigned long size)
{
    assert(size == STRIDE - 1);
    attempts++;
    if (denyAllocation) return 0;
    for (int i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++) {
        if (!occupied[i]) {
            byte *p = heap + 1 + STRIDE * i;
            occupied[i] = 1;
            memset(p, 0xa5, size);
            return p;
        }
    }
    assert(0 && "unexpected additional allocation");
    return 0;
}

static void WolfPalmFree(void *p)
{
    for (int i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++) {
        if (p == heap + 1 + STRIDE * i && occupied[i]) {
            assert(!memcmp(p, (byte[STRIDE - 1]){0}, STRIDE - 1));
            occupied[i] = 0;
            frees++;
            return;
        }
    }
    assert(0 && "free of unknown allocation");
}

static void PutRequest32(UInt8 *, UInt32);
static UInt32 PceNativeCall(NativeFuncType *entry, PalmTlsArmletMultiplyRequest *r)
{
    assert(entry && r == &request);
    calls++;
    byte *raw = r->left + PALM_TLS_ARMLET_GCM_RECORD_KEY;
    if (r->command == PALM_TLS_ARMLET_COMMAND_AES_GCM_CACHED_RECORD) {
        byte *p = r->left + PALM_TLS_ARMLET_GCM_CACHE_ADDRESS;
        UInt32 address = (UInt32)p[0] << 24 | (UInt32)p[1] << 16 | (UInt32)p[2] << 8 | p[3];
        UInt32 offset = address - (UInt32)(uintptr_t)heap;
        assert(offset % STRIDE == 4 && offset / STRIDE < PALM_TLS_ARMLET_AES_KEY_SLOTS);
        assert(occupied[offset / STRIDE]);
        PutRequest32(p, offset);
        prepare = r->left[PALM_TLS_ARMLET_GCM_CACHE_INIT];
        /* Hits must leave the poisoned key bytes untouched before the call. */
        if (!prepare)
            for (unsigned i = 0; i < 32; i++) assert(raw[i] == 0xa5);
    } else {
        assert(r->command == PALM_TLS_ARMLET_COMMAND_AES_GCM_RECORD);
        prepare = -1;
    }
    if (prepare) assert(!memcmp(raw, key, r->leftUsed));
    return injectError ? PALM_TLS_ARMLET_ERROR : PalmTlsArmletEntry(0, r, 0);
}
'''

cases = r'''
static int record(Aes *aes, unsigned ivLength, int decrypt)
{
    int result = 12345, before = calls;
    memset(request.left + PALM_TLS_ARMLET_GCM_RECORD_KEY, 0xa5, 32);
    int handled = PalmTlsArmletAesGcmCrypt(aes, 0, 0, 0, nonce, ivLength, tag, 16, 0, 0,
                                          decrypt, &result);
    assert(calls == before + handled);
    if (handled) assert(!memcmp(request.left + PALM_TLS_ARMLET_GCM_RECORD_KEY, (byte[32]){0}, 32));
    return result;
}

int main(void)
{
    Aes objects[PALM_TLS_ARMLET_AES_KEY_SLOTS + 1];
    byte tags[PALM_TLS_ARMLET_AES_KEY_SLOTS][16], saved[16];
    PalmTlsArmletHostMemory = heap;
    gRequestP = &request;
    gArmletEntryP = (NativeFuncType *)1;
    gArmletChecked = gArmletEnabled = true;
    for (int i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++) {
        unsigned length = i % 2 ? 32 : 16;
        memset(key, i + 1, sizeof(key));
        PalmTlsArmletAesGcmSetKey(&objects[i], key, length);
        assert(record(&objects[i], 8, 0) == 12345 && attempts == i);
        assert(record(&objects[i], 12, 0) == 0 && prepare == 1 && attempts == i + 1);
        assert(!memcmp(FindAesKey(&objects[i])->key, (byte[32]){0}, 32));
        memcpy(tags[i], tag, 16);
    }
    PalmTlsArmletAesGcmSetKey(&objects[4], key, 16);
    assert(record(&objects[4], 12, 0) == 12345);
    for (int i = 3; i >= 0; i--) {
        assert(record(&objects[i], 12, 0) == 0 && prepare == 0);
        assert(!memcmp(tags[i], tag, 16));
    }

    /* The first record may be forged. Only the per-key setup survives. */
    PalmTlsArmletAesGcmSetKey(&objects[0], key, 32);
    assert(frees == 1);
    memcpy(tag, tags[3], 16);
    tag[0] ^= 1;
    assert(record(&objects[0], 12, 1) == AES_GCM_AUTH_E && prepare == 1);
    memcpy(tag, tags[3], 16);
    assert(record(&objects[0], 12, 1) == 0 && prepare == 0);
    PalmTlsArmletAesGcmSetKey(&objects[0], key, 24);
    assert(frees == 2 && record(&objects[0], 12, 0) == 12345);

    /* Keep serving records under memory pressure, retry on a fresh key. */
    PalmTlsArmletAesGcmSetKey(&objects[0], key, 16);
    denyAllocation = 1;
    int before = attempts;
    assert(record(&objects[0], 12, 0) == 0 && prepare == -1 && attempts == before + 1);
    memcpy(saved, tag, 16);
    denyAllocation = 0;
    assert(record(&objects[0], 12, 1) == 0 && prepare == -1 && attempts == before + 1);
    PalmTlsArmletAesGcmSetKey(&objects[0], key, 16);
    assert(record(&objects[0], 12, 0) == 0 && prepare == 1 && !memcmp(saved, tag, 16));
    injectError = 1;
    assert(record(&objects[0], 12, 0) == BAD_STATE_E && frees == 3);
    injectError = 0;
    assert(record(&objects[0], 12, 0) == 12345);
    PalmTlsArmletAesGcmFree(&objects[1]);
    assert(frees == 4 && record(&objects[2], 12, 0) == 0 && prepare == 0);
    PalmTlsArmletDisable();
    assert(frees == 6 && !memcmp(gAesKeys, (PalmTlsArmletAesKey[4]){0}, sizeof(gAesKeys)));
    PalmTlsArmletAesGcmSetKey(&objects[0], key, 16);
    assert(!FindAesKey(&objects[0]));
    gArmletEnabled = true;
    PalmTlsArmletAesGcmSetKey(&objects[0], key, 16);
    assert(record(&objects[0], 12, 0) == 0 && prepare == 1);
    PalmTlsArmletShutdown();
    assert(frees == 7 && !memcmp(gAesKeys, (PalmTlsArmletAesKey[4]){0}, sizeof(gAesKeys)));
    return 0;
}
'''

with tempfile.TemporaryDirectory() as directory:
    build = Path(directory)
    unit = build / 'bridge.c'
    unit.write_text(preamble +
                    section('typedef struct PalmTlsArmletMultiplyRequest', 'typedef char PalmTlsArmletDigit') +
                    section('static DmOpenRef', 'static void SetRequestDigit') + runtime +
                    section('static void PutRequest32', 'static Boolean RunAesGcmKnownAnswer') +
                    section('void PalmTlsArmletAesGcmSetKey', 'int PalmTlsArmletChaChaPolyEnabled') +
                    section('void PalmTlsArmletDisable', '#if defined(PALM_WOLFSSL_WIDE_CERTS) && defined(WOLFSSL_RSA_VERIFY_ONLY)') +
                    section('void PalmTlsArmletShutdown', 'UInt16 PalmTlsArmletGetStatus') + cases)
    binary = build / 'bridge'
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-pointer-to-int-cast',
        '-DPALM_ARMLET_HOST_TEST', '-I' + str(root / 'arm'), '-I' + str(root / 'build/generated'),
        str(unit), str(root / 'arm/multiply.c'), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print('AES-GCM cache bridge lifecycle, record dispatch, erasure and allocation fallback passed')
