#!/usr/bin/env python3
"""Check trust ownership across context, ticket and cache changes."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

engine = (Path(__file__).resolve().parents[1] / 'src/tls_engine.c').read_text()
lifecycle = engine[engine.index('/* Serialized engine calls share immutable trust bytes'):
                   engine.index('static void CloseSession(')]
cache = engine[engine.index('typedef struct PalmParsedTrust'):
               engine.index('/* A per-slot context is reusable')]
common = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#define WOLFSSL_SUCCESS 1
typedef uint32_t UInt32;
typedef uint16_t UInt16;
typedef uint8_t UInt8;
typedef bool Boolean;
typedef int WOLFSSL, WOLFSSL_CTX, WOLFSSL_SESSION, WOLFSSL_CERT_MANAGER;
typedef struct { time_t now; } PalmTlsTrustClock;
enum { palmTlsVerifyNone, palmTlsVerifyExactPeer, palmTlsVerifyCaStore, palmTlsProtocolTls13 };
typedef struct {
    UInt16 verifyMode;
    const UInt8 *trustedPeerP;
    UInt32 trustedPeerLength;
} PalmTlsEngineParams;
typedef struct {
    void *contextP, *contextTrustP, *resumeTrustP, *sessionP, *resumeSessionP;
    UInt32 contextTrustLength, resumeTrustLength;
    UInt16 resumeVerifyMode, contextVerifyMode, allowResume, negotiatedProtocol;
    char contextHostname[32], resumeHostname[32], activeHostname[32];
    struct { struct { int ticketReady; } result; } profiler;
} PalmTlsEngineControl;
'''
test = common + r'''
#define PALM_TLS_ENGINE_PROTOCOL 13
#define PALM_WOLFSSL_PARSED_CA_CACHE
static int allocations, comparisons, copies, checks, loads, fail, stale, mixed, noDates;
'''
memory = r'''
static void *WolfPalmMalloc(size_t size) {
    if (fail) return NULL;
    ++allocations;
    return malloc(size);
}
static int MemCmp(const void *a, const void *b, size_t len) {
    ++comparisons;
    return memcmp(a, b, len);
}
#define MemMove(d,s,n) (++copies, memmove(d,s,n))
#define MemPtrFree(p) (--allocations, free(p))
#define StrNCopy strncpy
#define wolfSSL_CTX_free(p) ((void)(p))
'''
test += memory + r'''
#define wolfSSL_get1_session(p) malloc(sizeof(WOLFSSL_SESSION))
#define wolfSSL_SESSION_free free
#define PalmTlsWolfSessionHasTicket(p) 1
#define wolfSSL_CertManagerFree free
#define wolfSSL_CertManagerNew() malloc(sizeof(int))
#define wolfSSL_CTX_GetCertManager(c) (c)
#define PalmTlsTrustProfileEnter(p) ((void)0)
#define PalmTlsTrustProfileLeave() ((void)0)
static time_t now = 42;
#define WolfPalmTrustClockBegin(p) ((p)->now = now)
#define WolfPalmTrustClockEnd() ((void)0)
#define PalmTlsWolfFreeAnchorDates free
#define PalmTlsWolfCheckAnchorDates(p) (++checks, !stale)
static int PalmTlsWolfCloneAnchors(int *dst, const int *src) {
    assert(dst != src);
    *dst = *src;
    return 1;
}
static int PalmTlsWolfLoadAnchorDates(int *ctx, const UInt8 *data,
                                    UInt32 size, int format, void **dates) {
    ++loads;
    assert(size == 3 && format == 2);
    if (stale) return -1;
    *ctx = data[2];
    *dates = noDates ? NULL : malloc(1);
    return 1;
}

static int wolfSSL_CTX_load_verify_buffer(int *ctx, const UInt8 *data,
                                          UInt32 size, int format) {
    ++loads;
    assert(size == 3 && format == 2);
    if (stale && !mixed) return -1;
    *ctx = data[2];
    return 1;
}

#ifdef PALM_WOLFSSL_PARSED_CA_CACHE
''' + lifecycle + '''
#ifdef PALM_WOLFSSL_PARSED_CA_CACHE
''' + cache + r'''
static void take(PalmTlsEngineControl *slot, PalmTlsEngineParams *request) {
    slot->contextTrustP = AcquireTrust(request, request->trustedPeerLength);
    assert(slot->contextTrustP);
    slot->contextTrustLength = request->trustedPeerLength;
    slot->contextVerifyMode = request->verifyMode;
}
int main(void) {
    UInt8 caller[] = {1,2,3};
    PalmTlsEngineParams request = {palmTlsVerifyCaStore, caller, 3};
    PalmTlsEngineControl a = {0}, b = {0};
    int ca, cb;
    take(&a, &request);
    assert(LoadParsedTrust(&ca, a.contextTrustP, 3, 2) == 1 && ca == 3);
    a.allowResume = 1;
    a.sessionP = &ca;
    a.negotiatedProtocol = palmTlsProtocolTls13;
    SaveResumeSession(&a);
    SaveResumeSession(&a);
    assert(allocations == 1 && copies == 1 && comparisons == 0);
    assert(SameResumeTrust(&a, &request) && comparisons == 0);
    request.verifyMode = palmTlsVerifyExactPeer;
    assert(!SameResumeTrust(&a, &request));
    request.verifyMode = palmTlsVerifyCaStore;
    take(&b, &request);
    assert(b.contextTrustP == a.contextTrustP && comparisons == 1);
    ca = 9; /* A peer intermediate in the first context is not shared. */
    assert(LoadParsedTrust(&cb, b.contextTrustP, 3, 2) == 1 && cb == 3);
    for (int i = 0; i < 100; ++i) assert(AnchorDatesCurrent(a.contextTrustP));
    assert(checks == 1 && loads == 1 && allocations == 1 && copies == 1);
    FreeContext(&a);
    FreeContext(&b);
    caller[2] = 4; /* Same caller address and length, different trust. */
    assert(!SameTrust(a.resumeVerifyMode, 3, a.resumeTrustP, &request));
    take(&b, &request);
    assert(LoadParsedTrust(&cb, b.contextTrustP, 3, 2) == 1 && cb == 4);
    assert(!SameResumeTrust(&a, &request) && allocations == 2);
    assert(TrustData(a.resumeTrustP)[2] == 3);
    caller[2] = 3;
    take(&a, &request);
    ++now;
    assert(a.contextTrustP != a.resumeTrustP && SameResumeTrust(&a, &request));
    --now; /* A backward clock change must also force a check. */
    stale = 1;
    assert(!SameResumeTrust(&a, &request)); /* Evicted snapshot still has dates. */
    stale = 0;
    FreeResume(&a);
    FreeContext(&a);
    assert(allocations == 1);
    FreeContext(&b);
    stale = 1;
    caller[2] = 4;
    take(&b, &request);
    assert(LoadParsedTrust(&cb, b.contextTrustP, 3, 2) < 0);
    assert(checks == 4 && loads == 3 && !parsedTrust.ownedP);
    FreeContext(&b);
    FreeParsedTrust();
    assert(!allocations);
    /* A previous context and ticket must not borrow dates for the surviving
     * subset when an anchor in their bundle expires. */
    stale = 0;
    take(&a, &request);
    assert(LoadParsedTrust(&ca, a.contextTrustP, 3, 2) == 1);
    SaveResumeSession(&a);
    assert(AnchorDatesCurrent(a.contextTrustP) && SameResumeTrust(&a, &request));
    ++now;
    stale = mixed = 1;
    assert(!AnchorDatesCurrent(a.contextTrustP));
    take(&b, &request);
    assert(LoadParsedTrust(&cb, b.contextTrustP, 3, 2) == 1);
    assert(!parsedTrust.ownedP && !SameResumeTrust(&a, &request));
    stale = mixed = 0;
    assert(!AnchorDatesCurrent(a.contextTrustP));
    FreeResume(&a);
    FreeContext(&a);
    FreeContext(&b);

    /* Failure to retain dates permits the fresh open only. */
    noDates = 1;
    take(&a, &request);
    assert(LoadParsedTrust(&ca, a.contextTrustP, 3, 2) == 1);
    SaveResumeSession(&a);
    assert(!AnchorDatesCurrent(a.contextTrustP) && !SameResumeTrust(&a, &request));
    FreeResume(&a);
    FreeContext(&a);
    assert(!allocations);
    assert(!AcquireTrust(&request, UINT32_MAX));
    fail = 1;
    assert(!AcquireTrust(&request, 3) && !allocations);
    return 0;
}
'''
test12 = common + r'''
#define PALM_TLS_ENGINE_PROTOCOL 12
static int allocations, comparisons, copies, fail;
''' + memory + r'''
#define wolfSSL_get1_session(p) (fail ? NULL : malloc(sizeof(WOLFSSL_SESSION)))
#define wolfSSL_SESSION_free free
#ifdef PALM_WOLFSSL_PARSED_CA_CACHE
''' + lifecycle + r'''
int main(void) {
    UInt8 caller[] = {1, 2, 3};
    PalmTlsEngineParams request = {palmTlsVerifyCaStore, caller, 3};
    PalmTlsEngineControl slot = {0};
    slot.sessionP = &slot;
    slot.allowResume = true;
    strcpy(slot.activeHostname, "localhost");
    for (int n = 0; n < 2; ++n) {
        void *owned = WolfPalmMalloc(3);
        MemMove(owned, caller, 3);
        slot.contextTrustP = owned;
        slot.contextTrustLength = 3;
        slot.contextVerifyMode = request.verifyMode;
        /* A failed save must leave the old session and new context intact. */
        fail = 1;
        SaveResumeSession(&slot);
        assert(slot.contextTrustP == owned && slot.contextTrustLength == 3);
        assert((slot.resumeSessionP != NULL) == (n != 0));
        fail = 0;
        SaveResumeSession(&slot);
        assert(slot.resumeTrustP == owned && slot.resumeTrustLength == 3);
        assert(!slot.contextTrustP && !slot.contextTrustLength);
        FreeContext(&slot);
        assert(allocations == 1 && copies == n + 1);
        assert(!strcmp(slot.resumeHostname, "localhost"));
        assert(SameResumeTrust(&slot, &request));
        request.verifyMode = palmTlsVerifyExactPeer;
        assert(!SameResumeTrust(&slot, &request));
        request.verifyMode = palmTlsVerifyCaStore;
        ++caller[2];
        assert(!SameResumeTrust(&slot, &request));
    }
    FreeResume(&slot);
    assert(!allocations);
    return 0;
}
'''

with tempfile.TemporaryDirectory() as directory:
    path = Path(directory)
    unit, binary = path / 'test.c', path / 'test'
    for source in (test12, test):
        unit.write_text(source)
        subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
            '-std=c17', '-Wall', '-Wextra', '-Werror', str(unit), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
print('TLS 1.2 trust transfer and ARM TLS 1.3 snapshot, cache and ticket lifetime passed')
