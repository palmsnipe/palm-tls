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
#define PALM_WOLFSSL_WIDE_CERTS
#define PALM_WOLFSSL_RSA4096
#define PALM_TLS_MAX_CONCURRENT_SESSIONS 2
enum { palmTlsArmUnavailable, palmTlsArmSelfTestFailed };
#define MemMove memmove
#define MemCmp memcmp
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
static int calls, prepare, injectError, corruptOutput = -1;
_Alignas(4) static struct {
    byte pad[2];
    PalmTlsArmletMultiplyRequest request;
} storage;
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
    assert(entry && r == &storage.request);
    calls++;
    if (r->command == PALM_TLS_ARMLET_COMMAND_AES_GCM_PREPARE) {
        assert((r->leftUsed == 16 || r->leftUsed == 32) && !r->rightUsed);
        if (injectError) {
            /* Failure before the kernel consumes the raw key. */
            memset(r->output, 0xee, sizeof(r->output));
            return PALM_TLS_ARMLET_ERROR;
        }
        UInt32 status = PalmTlsArmletEntry(0, r, 0);
        assert(!memcmp(r->left, (byte[32]){0}, 32));
        if (corruptOutput >= 0) r->output[corruptOutput] ^= 1;
        return status;
    }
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
    byte *raw = storage.request.left + PALM_TLS_ARMLET_GCM_RECORD_KEY;
    memset(raw, 0xa5, 32);
    int handled = PalmTlsArmletAesGcmCrypt(aes, 0, 0, 0, nonce, ivLength, tag, 16, 0, 0,
                                          decrypt, &result);
    assert(calls == before + handled);
    if (handled) assert(!memcmp(raw, (byte[32]){0}, 32));
    return result;
}

/* Guard both exports independently, including an unaligned destination. */
_Alignas(4) static byte schedule[242], hash[18];

static int prepareKey(Aes *aes, unsigned length, int expectedCalls)
{
    int before = calls;
    memset(&storage.request, 0xa5, sizeof(storage.request));
    memset(schedule, 0xa5, sizeof(schedule));
    memset(hash, 0xa5, sizeof(hash));
    int ok = PalmTlsArmletAesGcmPrepare(aes, key, length, schedule + 1, hash + 1);
    assert(calls == before + expectedCalls);
    if (expectedCalls)
        assert(!memcmp(&storage.request, &(PalmTlsArmletMultiplyRequest){0}, sizeof(storage.request)));
    assert(schedule[0] == 0xa5 && schedule[241] == 0xa5 && hash[0] == 0xa5 && hash[17] == 0xa5);
    if (!ok) {
        for (unsigned i = 1; i <= 240; i++) assert(schedule[i] == 0xa5);
        for (unsigned i = 1; i <= 16; i++) assert(hash[i] == 0xa5);
    }
    return ok;
}

static void checkPreparedKey(Aes *aes, unsigned length)
{
    /* H = AES_K(0) for the 16- and 32-byte ascending key sequences. */
    static const byte expectedH[2][16] = {
        {0xc6,0xa1,0x3b,0x37,0x87,0x8f,0x5b,0x82,0x6f,0x4f,0x81,0x62,0xa1,0xc8,0xd8,0x79},
        {0xf2,0x90,0x00,0xb6,0x2a,0x49,0x9f,0xd0,0xa9,0xf3,0x9a,0x6a,0xdd,0x2e,0x77,0x80}
    };
    Aes legacy;
    PalmTlsArmletAesGcmSetKey(&legacy, key, length);
    assert(record(&legacy, 12, 0) == 0 && prepare == 1);
    byte saved[16];
    memcpy(saved, tag, 16);
    /* The deliberately misaligned allocation needs three bytes of padding. */
    byte *cache = FindAesKey(&legacy)->cacheAllocation + 3;
    assert(prepareKey(aes, length, 1));
    PalmTlsArmletAesKey *slot = FindAesKey(aes);
    assert(slot && !slot->firstRecord && slot->length == length && slot->cacheAllocation);
    assert(!memcmp(slot->key, (byte[32]){0}, 32));
    assert(!memcmp(cache, slot->cacheAllocation + 3, PALM_TLS_ARMLET_GCM_CACHE_BYTES));
    for (unsigned i = 0; i < 240; i += 4) {
        UInt32 word;
        byte expected[4];
        memcpy(&word, cache + i, sizeof(word));
        PutRequest32(expected, word);
        assert(!memcmp(schedule + 1 + i, expected, 4));
    }
    assert(!memcmp(schedule + 1, key, length));
    if (length == 16) assert(!memcmp(schedule + 177, (byte[64]){0}, 64));
    assert(!memcmp(hash + 1, expectedH[length == 32], 16));
    PalmTlsArmletAesGcmFree(&legacy);
    int before = attempts;
    assert(record(aes, 12, 0) == 0 && prepare == 0 && !memcmp(tag, saved, 16));
    tag[0] ^= 1;
    assert(record(aes, 12, 1) == AES_GCM_AUTH_E && prepare == 0);
    tag[0] ^= 1;
    assert(record(aes, 12, 1) == 0 && prepare == 0 && attempts == before);
}

static void checkPrepare(Aes *objects)
{
    Aes *aes = &objects[0];
    assert(RunAesGcmPrepareKnownAnswer(false));
    assert(RunAesGcmPrepareKnownAnswer(true));
    corruptOutput = PALM_TLS_ARMLET_GCM_SCHEDULE_BYTES;
    assert(!RunAesGcmPrepareKnownAnswer(false));
    corruptOutput = 224;
    assert(!RunAesGcmPrepareKnownAnswer(true));
    corruptOutput = -1;
    assert(!memcmp(&storage.request, &(PalmTlsArmletMultiplyRequest){0}, sizeof(storage.request)));
    for (unsigned i = 0; i < sizeof(key); i++) key[i] = (byte)i;
    int before = attempts, dispatched = calls;
    gAesGcmPrepareEnabled = false;
    assert(!prepareKey(aes, 16, 0));
    gAesGcmPrepareEnabled = true;
    gArmletEnabled = false;
    assert(!prepareKey(aes, 16, 0));
    gArmletEnabled = true;
    gRequestP = 0;
    assert(!prepareKey(aes, 16, 0));
    gRequestP = &storage.request;
    assert(!prepareKey(0, 16, 0) && !prepareKey(aes, 0, 0));
    assert(!prepareKey(aes, 24, 0) && !prepareKey(aes, UINT32_MAX, 0));
    assert(!PalmTlsArmletAesGcmPrepare(aes, 0, 16, schedule, hash));
    assert(!PalmTlsArmletAesGcmPrepare(aes, key, 16, 0, hash));
    assert(!PalmTlsArmletAesGcmPrepare(aes, key, 16, schedule, 0));
    assert(calls == dispatched && attempts == before && !FindAesKey(aes));

    checkPreparedKey(aes, 32);
    checkPreparedKey(aes, 16);
    /* Failed rekey must leave no stale slot. Exercise the caller's fallback. */
    injectError = 1;
    assert(!prepareKey(aes, 32, 1) && !FindAesKey(aes));
    injectError = 0;
    PalmTlsArmletAesGcmSetKey(aes, key, 32);
    assert(record(aes, 12, 0) == 0 && prepare == 1);
    denyAllocation = 1;
    assert(!prepareKey(aes, 16, 0) && !FindAesKey(aes));
    PalmTlsArmletAesGcmSetKey(aes, key, 16);
    assert(record(aes, 12, 0) == 0 && prepare == -1);
    denyAllocation = 0;
    byte tags[PALM_TLS_ARMLET_AES_KEY_SLOTS][16];
    for (int i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++) {
        key[0] = (byte)i;
        assert(prepareKey(&objects[i], 16, 1));
        assert(record(&objects[i], 12, 0) == 0 && prepare == 0);
        memcpy(tags[i], tag, 16);
    }
    before = attempts;
    assert(!prepareKey(&objects[PALM_TLS_ARMLET_AES_KEY_SLOTS], 16, 0));
    assert(attempts == before);
    for (int i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++) {
        assert(record(&objects[i], 12, 0) == 0 && prepare == 0);
        assert(!memcmp(tags[i], tag, 16));
    }
    /* An occupied object can still replace its own key when the table is full. */
    assert(prepareKey(aes, 32, 1));
    assert(record(aes, 12, 0) == 0 && prepare == 0 && memcmp(tags[0], tag, 16));
    PalmTlsArmletDisable();
    assert(!gAesGcmPrepareEnabled);
    for (int i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++) assert(!occupied[i]);
}

int main(void)
{
    Aes objects[PALM_TLS_ARMLET_AES_KEY_SLOTS + 1];
    byte tags[PALM_TLS_ARMLET_AES_KEY_SLOTS][16], saved[16];
    PalmTlsArmletHostMemory = heap;
    gRequestP = &storage.request;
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

    gRequestP = &storage.request;
    gArmletEntryP = (NativeFuncType *)1;
    gArmletChecked = gArmletEnabled = true;
    checkPrepare(objects);
    gArmletEnabled = gAesGcmPrepareEnabled = true;
    assert(prepareKey(&objects[0], 32, 1));
    PalmTlsArmletShutdown();
    assert(!gAesGcmPrepareEnabled && !memcmp(gAesKeys, (PalmTlsArmletAesKey[4]){0}, sizeof(gAesKeys)));
    for (int i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++) assert(!occupied[i]);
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
                    section('void PalmTlsArmletDisable', '#if defined(PALM_WOLFSSL_RSA4096) && defined(WOLFSSL_RSA_VERIFY_ONLY)') +
                    section('void PalmTlsArmletShutdown', 'UInt16 PalmTlsArmletGetStatus') + cases)
    binary = build / 'bridge'
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-pointer-to-int-cast',
        '-DPALM_ARMLET_HOST_TEST', '-I' + str(root / 'arm'), '-I' + str(root / 'build/generated'),
        str(unit), str(root / 'arm/multiply.c'), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print('AES-GCM preparation, cache lifecycle, record dispatch, erasure and fallback passed')
