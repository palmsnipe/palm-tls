#include <PalmOS.h>

#define PALMOS 1
#define PALM_TLS_LIB_BUILD 1
#include "palm_tls.h"
#include "tls_internal.h"

extern void jmptable(void);

/* These structures cross an application/library ABI boundary. Fail the Palm
 * build if a compiler flag or future edit silently changes their layout. */
typedef char PalmTlsAssertExchangeParams[
    sizeof(PalmTlsExchangeParams) == PALM_TLS_EXCHANGE_PARAMS_SIZE ? 1 : -1];
typedef char PalmTlsAssertExchangeResult[
    sizeof(PalmTlsExchangeResult) == PALM_TLS_EXCHANGE_RESULT_SIZE ? 1 : -1];
typedef char PalmTlsAssertStreamParams[
    sizeof(PalmTlsStreamParams) == PALM_TLS_STREAM_PARAMS_SIZE ? 1 : -1];
typedef char PalmTlsAssertStreamResult[
    sizeof(PalmTlsStreamResult) == PALM_TLS_STREAM_RESULT_SIZE ? 1 : -1];
typedef char PalmTlsAssertSessionOpenParams[
    sizeof(PalmTlsSessionOpenParams) == PALM_TLS_SESSION_OPEN_PARAMS_SIZE
        ? 1 : -1];
typedef char PalmTlsAssertSessionOpenResult[
    sizeof(PalmTlsSessionOpenResult) == PALM_TLS_SESSION_OPEN_RESULT_SIZE
        ? 1 : -1];
typedef char PalmTlsAssertSessionIoParams[
    sizeof(PalmTlsSessionIoParams) == PALM_TLS_SESSION_IO_PARAMS_SIZE
        ? 1 : -1];
typedef char PalmTlsAssertSessionIoResult[
    sizeof(PalmTlsSessionIoResult) == PALM_TLS_SESSION_IO_RESULT_SIZE
        ? 1 : -1];
typedef char PalmTlsAssertSelfTestResult[
    sizeof(PalmTlsSelfTestResult) == PALM_TLS_SELF_TEST_RESULT_SIZE ? 1 : -1];
typedef char PalmTlsAssertVerifyProfile[
    sizeof(PalmTlsVerifyProfile) == PALM_TLS_VERIFY_PROFILE_SIZE ? 1 : -1];
typedef char PalmTlsAssertSelfTestProfileResult[
    sizeof(PalmTlsSelfTestProfileResult) == PALM_TLS_SELF_TEST_PROFILE_RESULT_SIZE ? 1 : -1];

typedef char PalmTlsAssertHandshakePhaseProfile[
    sizeof(PalmTlsHandshakePhaseProfile) == PALM_TLS_HANDSHAKE_PHASE_PROFILE_SIZE ? 1 : -1];
typedef char PalmTlsAssertSessionProfile[
    sizeof(PalmTlsSessionProfile) == PALM_TLS_SESSION_PROFILE_SIZE ? 1 : -1];

typedef char PalmTlsAssertEcdhePhaseProfile[
    sizeof(PalmTlsEcdhePhaseProfile) == PALM_TLS_ECDHE_PHASE_PROFILE_SIZE ? 1 : -1];
typedef char PalmTlsAssertSessionEcdheProfile[
    sizeof(PalmTlsSessionEcdheProfile) == PALM_TLS_SESSION_ECDHE_PROFILE_SIZE ? 1 : -1];

typedef char PalmTlsAssertLoadProfile[sizeof(PalmTlsLoadProfile) == PALM_TLS_LOAD_PROFILE_SIZE ? 1 : -1];
typedef char PalmTlsAssertTrustProfile[sizeof(PalmTlsTrustProfile) == PALM_TLS_TRUST_PROFILE_SIZE ? 1 : -1];
typedef char PalmTlsAssertStartupProfile[sizeof(PalmTlsSessionStartupProfile) == PALM_TLS_SESSION_STARTUP_PROFILE_SIZE ? 1 : -1];
typedef char PalmTlsAssertSignatureProfile[sizeof(PalmTlsSessionSignatureProfile) ==
    PALM_TLS_SESSION_SIGNATURE_PROFILE_SIZE ? 1 : -1];
typedef char PalmTlsAssertSignatureSourceProfile[sizeof(PalmTlsSessionSignatureSourceProfile) ==
    PALM_TLS_SESSION_SIGNATURE_SOURCE_PROFILE_SIZE ? 1 : -1];
_Static_assert(sizeof(PalmTlsIdentityParams) == PALM_TLS_IDENTITY_PARAMS_SIZE,
    "Identity parameter ABI changed");
_Static_assert(sizeof(PalmTlsIdentityResult) == PALM_TLS_IDENTITY_RESULT_SIZE,
    "Identity result ABI changed");
_Static_assert(sizeof(PalmTlsPinnedSessionParams) ==
    PALM_TLS_PINNED_SESSION_PARAMS_SIZE, "Pinned session parameter ABI changed");

_Static_assert(sizeof(PalmTlsStylusSample) == 10, "Stylus sample ABI changed");
_Static_assert(PALM_TLS_HOST_SEED_SIZE == PALM_TLS_DRBG_SEED_SIZE,
    "Host seed size must match the DRBG seed size");

static PalmTlsLibraryState *LibraryState(UInt16 refNum)
{
    SysLibTblEntryPtr entryP = SysLibTblEntry(refNum);
    return entryP != 0 ? (PalmTlsLibraryState *)entryP->globalsP : 0;
}

static UInt32 NextSessionId(PalmTlsLibraryState *stateP)
{
    UInt16 slot;
    /* Closed slots retain a queryable profile. Reserve those IDs as well as
     * active session IDs when the 16-bit generator wraps. At most four IDs
     * are reserved by the two slots, so this loop always finds a free ID. */
    for (;;) {
        stateP->nextSessionId++;
        if (stateP->nextSessionId == 0) stateP->nextSessionId = 1;
        for (slot = 0; slot < PALM_TLS_MAX_SESSIONS; slot++) {
            PalmTlsEngineControl *controlP = &stateP->engine.controls[slot];
            if (controlP->sessionId == stateP->nextSessionId ||
                (controlP->profiler.enabled &&
                 controlP->profiler.result.sessionId == stateP->nextSessionId)) break;
        }
        if (slot == PALM_TLS_MAX_SESSIONS) return stateP->nextSessionId;
    }
}

static Boolean EngineResourcesPresent(DmOpenRef databaseP,
                                      DmResID firstSegmentId,
                                      DmResID relocationId)
{
    UInt16 index;
    UInt16 segmentCount = firstSegmentId == PALM_TLS13_SEGMENT_FIRST_ID ||
        firstSegmentId == PALM_TLS_BROWSER_SEGMENT_FIRST_ID ?
        PALM_TLS_SEGMENT_COUNT : PALM_TLS_LEGACY_SEGMENT_COUNT;
    for (index = 0; index < segmentCount; index++)
        if (DmFindResource(databaseP, PALM_TLS_SEGMENT_TYPE,
                firstSegmentId + index, 0) == dmMaxRecordIndex)
            return false;
    return DmFindResource(databaseP, PALM_TLS_RELOC_TYPE,
        relocationId, 0) != dmMaxRecordIndex;
}

static UInt32 InstalledProtocolCapabilities(void)
{
    UInt32 capabilities = 0;
    LocalID databaseId = DmFindDatabase(0, PALM_TLS_LIB_NAME);
    DmOpenRef databaseP;
    if (databaseId == 0) return 0;
    databaseP = DmOpenDatabase(0, databaseId, dmModeReadOnly);
    if (databaseP == 0) return 0;
    if (EngineResourcesPresent(databaseP, PALM_TLS11_SEGMENT_FIRST_ID,
            PALM_TLS11_RELOC_ID))
        capabilities |= PALM_TLS_CAP_TLS_1_1;
    if (EngineResourcesPresent(databaseP, PALM_TLS12_SEGMENT_FIRST_ID,
            PALM_TLS12_RELOC_ID))
        capabilities |= PALM_TLS_CAP_TLS_1_2;
    if (EngineResourcesPresent(databaseP, PALM_TLS13_SEGMENT_FIRST_ID,
            PALM_TLS13_RELOC_ID))
        capabilities |= PALM_TLS_CAP_TLS_1_3;
    if (EngineResourcesPresent(databaseP, PALM_TLS_BROWSER_SEGMENT_FIRST_ID,
            PALM_TLS_BROWSER_RELOC_ID)) {
        capabilities |= PALM_TLS_CAP_TLS_1_2 | PALM_TLS_CAP_TLS_1_3 |
            PALM_TLS_CAP_MODERN;
#ifndef PALM_TLS_INSECURE_TEST_RANDOM
        capabilities |= PALM_TLS_CAP_HOST_SEED | PALM_TLS_CAP_BROWSER_STYLUS_SEED;
#endif
    }
    DmCloseDatabase(databaseP);
    return capabilities;
}

static Boolean SupportsProtocol(UInt32 capabilities, UInt16 protocol)
{
    if (protocol == palmTlsProtocolTls11)
        return (capabilities & PALM_TLS_CAP_TLS_1_1) != 0;
    if (protocol == palmTlsProtocolTls12)
        return (capabilities & PALM_TLS_CAP_TLS_1_2) != 0;
    if (protocol == palmTlsProtocolTls13)
        return (capabilities & PALM_TLS_CAP_TLS_1_3) != 0;
    if (protocol == palmTlsProtocolModern)
        return (capabilities & PALM_TLS_CAP_MODERN) != 0;
    return false;
}

static Boolean ProtocolAvailable(UInt16 protocol)
{
    return SupportsProtocol(InstalledProtocolCapabilities(), protocol);
}

#ifdef PALM_TLS_ARM_RESIDENT
/* The resident PRC stays installed across engine purges. Reuse only
 * positive resource checks while the library is open. Never cache random
 * readiness or a failed lookup. LoadEngine still checks every resource. */
static Boolean ResidentProtocolAvailable(PalmTlsLibraryState *stateP, UInt16 protocol)
{
    if (stateP->engine.loaded && stateP->engine.protocol == protocol) return true;
    if (!SupportsProtocol(stateP->installedProtocols, protocol))
        stateP->installedProtocols = InstalledProtocolCapabilities();
    return SupportsProtocol(stateP->installedProtocols, protocol);
}
#endif

#ifndef PALM_TLS_INSECURE_TEST_RANDOM
/* A Feature Manager chunk outlives library unloads, but is discarded on
 * reset. Never put the seed in preferences or a backup-restorable database. */
#define SEED_FEATURE 0x5253
#define HOST_SEED_FEATURE 0x5254
#define BROWSER_STYLUS_SEED_FEATURE 0x5255
#define SEED_VERSION 1
#define SEED_LIMIT 1024

typedef struct {
    UInt16 version;
    UInt16 remaining;
    UInt8 seed[PALM_TLS_DRBG_SEED_SIZE];
    UInt16 checksum;
} SavedSeed;

static UInt16 SeedChecksum(const SavedSeed *seedP)
{
    return Crc16CalcBlock(seedP, sizeof(*seedP) - sizeof(seedP->checksum), 0);
}

static void DiscardSavedSeed(UInt16 featureId, void *slotP)
{
    SavedSeed invalid;
    MemSet(&invalid, sizeof(invalid), 0);
    DmWrite(slotP, 0, &invalid, sizeof(invalid));
    FtrPtrFree(PALM_TLS_LIB_CREATOR, featureId);
}

static Boolean HasLiveSessions(const PalmTlsLibraryState *stateP)
{
    for (UInt16 index = 0; index < PALM_TLS_MAX_SESSIONS; index++) {
        const PalmTlsEngineControl *controlP = &stateP->engine.controls[index];
        if (controlP->active || controlP->opening) return true;
    }
    return false;
}

static void RetireExhaustedSeed(PalmTlsDrbg *drbgP, Boolean *activeP, UInt16 featureId)
{
    UInt32 feature;
    if (*activeP && !PalmTlsDrbgReady(drbgP)) {
        *activeP = false;
        if (FtrGet(PALM_TLS_LIB_CREATOR, featureId, &feature) == errNone &&
            MemPtrSize((void *)feature) == sizeof(SavedSeed))
            DiscardSavedSeed(featureId, (void *)feature);
    }
}

/* Release the working seed only after replacing the cached one. */
static Boolean UseSavedSeed(PalmTlsLibraryState *stateP, PalmTlsDrbg *targetP,
    UInt16 featureId, UInt16 protocol, const UInt8 *freshP)
{
    UInt32 feature;
    Err error = FtrGet(PALM_TLS_LIB_CREATOR, featureId, &feature);
    if (error != errNone && (!freshP || error != ftrErrNoSuchFeature)) return false;
    void *slotP = error == errNone ? (void *)feature : NULL;
    if (slotP && MemPtrSize(slotP) != sizeof(SavedSeed)) return false;

    SavedSeed saved;
    UInt8 derived[2 * PALM_TLS_DRBG_SEED_SIZE];
    Boolean ready = false;
    MemSet(&saved, sizeof(saved), 0);
    if (freshP) {
        saved.version = SEED_VERSION;
        saved.remaining = SEED_LIMIT;
        MemMove(saved.seed, freshP, sizeof(saved.seed));
    } else {
        if (!slotP) goto done;
        MemMove(&saved, slotP, sizeof(saved));
        if (saved.version != SEED_VERSION || saved.remaining == 0 ||
            saved.remaining > SEED_LIMIT || saved.checksum != SeedChecksum(&saved))
            goto done;
    }

    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    MemSet(&params, sizeof(params), 0);
    params.protocol = protocol;
    params.command = palmTlsEngineRotateSeed;
    params.requestP = saved.seed;
    params.responseP = derived;
    if (PalmTlsExecute(stateP, &params, &result) != palmTlsStatusOk) goto done;
    if (!slotP && FtrPtrNew(PALM_TLS_LIB_CREATOR, featureId, sizeof(saved),
            &slotP) != errNone) goto done;
    --saved.remaining;
    MemMove(saved.seed, derived, sizeof(saved.seed));
    saved.checksum = SeedChecksum(&saved);
    ready = DmWrite(slotP, 0, &saved, sizeof(saved)) == errNone &&
        MemCmp(slotP, &saved, sizeof(saved)) == 0;
    if (ready) {
        PalmTlsDrbgClear(targetP, sizeof(*targetP));
        MemMove(targetP->seed, derived + PALM_TLS_DRBG_SEED_SIZE,
            sizeof(targetP->seed));
        targetP->seedPending = true;
    } else {
        /* A partly committed write must not become a reusable successor. */
        DiscardSavedSeed(featureId, slotP);
    }
done:
    PalmTlsDrbgClear(derived, sizeof(derived));
    PalmTlsDrbgClear(&saved, sizeof(saved));
    return ready;
}
#endif

static UInt32 PinnedRandomCapability(PalmTlsLibraryState *stateP)
{
#ifndef PALM_TLS_INSECURE_TEST_RANDOM
    if (stateP && !stateP->triedSavedSeed && !PalmTlsDrbgReady(&stateP->drbg)) {
        stateP->triedSavedSeed = true;
        stateP->stylusSeed = UseSavedSeed(stateP, &stateP->drbg,
            SEED_FEATURE, palmTlsProtocolTls13, NULL);
    }
#endif
    if (!stateP || !PalmTlsDrbgReady(&stateP->drbg)) return 0;
    if (stateP->stylusSeed) return PALM_TLS_CAP_STYLUS_RANDOM;
#ifdef PALM_TLS_INSECURE_TEST_RANDOM
    return PALM_TLS_CAP_TEST_RANDOM;
#else
    return 0;
#endif
}

static Boolean HostRandomReady(PalmTlsLibraryState *stateP)
{
#ifndef PALM_TLS_INSECURE_TEST_RANDOM
    if (stateP) RetireExhaustedSeed(&stateP->hostDrbg, &stateP->hostSeedActive, HOST_SEED_FEATURE);
    if (stateP && !stateP->triedHostSeed &&
        !PalmTlsDrbgReady(&stateP->hostDrbg)) {
        /* Engine rotation can be busy if a legacy client owns a slot. */
        if (HasLiveSessions(stateP)) return false;
        stateP->triedHostSeed = true;
        stateP->hostSeedActive = UseSavedSeed(stateP, &stateP->hostDrbg, HOST_SEED_FEATURE,
            palmTlsProtocolModern, NULL);
    }
#endif
    return stateP && PalmTlsDrbgReady(&stateP->hostDrbg);
}

static Boolean BrowserStylusReady(PalmTlsLibraryState *stateP)
{
#ifndef PALM_TLS_INSECURE_TEST_RANDOM
    if (!stateP) return false;
    RetireExhaustedSeed(&stateP->browserStylusDrbg, &stateP->browserStylusSeedActive,
                        BROWSER_STYLUS_SEED_FEATURE);
    if (!stateP->triedBrowserStylusSeed && !PalmTlsDrbgReady(&stateP->browserStylusDrbg)) {
        if (HasLiveSessions(stateP)) return false;
        stateP->triedBrowserStylusSeed = true;
        stateP->browserStylusSeedActive = UseSavedSeed(stateP, &stateP->browserStylusDrbg,
            BROWSER_STYLUS_SEED_FEATURE, palmTlsProtocolModern, NULL);
    }
#endif
    return stateP && PalmTlsDrbgReady(&stateP->browserStylusDrbg);
}

#ifdef PALM_TLS_INSECURE_TEST_RANDOM
static void LoadTestSeed(PalmTlsDrbg *drbgP)
{
    LocalID databaseId = DmFindDatabase(0, PALM_TLS_LIB_NAME);
    if (!databaseId) return;
    DmOpenRef databaseP = DmOpenDatabase(0, databaseId, dmModeReadOnly);
    if (!databaseP) return;
    UInt16 index = DmFindResource(databaseP, 'tRng', 1, NULL);
    MemHandle handle = index == dmMaxRecordIndex ? NULL :
        DmGetResourceIndex(databaseP, index);
    if (handle) {
        if (MemHandleSize(handle) == sizeof(drbgP->seed)) {
            const UInt8 *bytesP = MemHandleLock(handle);
            if (bytesP) {
                MemMove(drbgP->seed, bytesP, sizeof(drbgP->seed));
                drbgP->seedPending = true;
                MemHandleUnlock(handle);
            }
        }
        DmReleaseResource(handle);
    }
    DmCloseDatabase(databaseP);
}
#endif

/* Keep the original argument list on standalone 68K. */
#ifdef PALM_TLS_ARM_RESIDENT
static Boolean ValidCommonForState(PalmTlsLibraryState *stateP,
#else
#define ValidCommonForState(stateP, ...) ValidCommon(__VA_ARGS__)
static Boolean ValidCommon(
#endif
    UInt16 structSize, UInt16 expectedSize,
    UInt16 protocol, UInt16 verifyMode,
    const Char *hostnameP,
    const UInt8 *trustedPeerP,
    UInt32 trustedPeerLength, const void *requestP,
    UInt32 requestLength, Int32 timeoutTicks)
{
    return structSize == expectedSize && hostnameP != 0 &&
        hostnameP[0] != '\0' && StrLen(hostnameP) <= 255 &&
        requestP != 0 && requestLength != 0 && timeoutTicks > 0 &&
#ifdef PALM_TLS_ARM_RESIDENT
        ResidentProtocolAvailable(stateP, protocol) &&
#else
        ProtocolAvailable(protocol) &&
#endif
        (verifyMode == palmTlsVerifyNone ||
         verifyMode == palmTlsVerifyExactPeer ||
         verifyMode == palmTlsVerifyCaStore) &&
        (verifyMode == palmTlsVerifyNone ||
         (trustedPeerP != 0 && trustedPeerLength != 0));
}

Err PalmTlsLibStart(UInt16 refNum, SysLibTblEntryPtr entryP)
{
    (void)refNum;
    entryP->dispatchTblP = (MemPtr)jmptable;
    entryP->globalsP = 0;
    return errNone;
}

Err PalmTlsLibOpen(UInt16 refNum)
{
    SysLibTblEntryPtr entryP = SysLibTblEntry(refNum);
    PalmTlsLibraryState *stateP;
    if (entryP == 0) return sysErrParamErr;
    stateP = (PalmTlsLibraryState *)entryP->globalsP;
    if (stateP == 0) {
        stateP = (PalmTlsLibraryState *)MemPtrNew(sizeof(*stateP));
        if (stateP == 0) return memErrNotEnoughSpace;
        Err error = MemPtrSetOwner(stateP, 0);
        if (error != errNone) {
            MemPtrFree(stateP);
            return error;
        }
        MemSet(stateP, sizeof(*stateP), 0);
#ifdef PALM_TLS_INSECURE_TEST_RANDOM
        LoadTestSeed(&stateP->drbg);
#endif
        entryP->globalsP = stateP;
    }
    stateP->openCount++;
    return errNone;
}

Err PalmTlsLibClose(UInt16 refNum)
{
    SysLibTblEntryPtr entryP = SysLibTblEntry(refNum);
    PalmTlsLibraryState *stateP;
    if (entryP == 0 || entryP->globalsP == 0) return sysErrParamErr;
    stateP = (PalmTlsLibraryState *)entryP->globalsP;
    if (stateP->openCount > 0) stateP->openCount--;
    if (stateP->openCount == 0) {
        PalmTlsUnloadEngine(stateP);
#ifndef PALM_TLS_INSECURE_TEST_RANDOM
        RetireExhaustedSeed(&stateP->hostDrbg, &stateP->hostSeedActive, HOST_SEED_FEATURE);
        RetireExhaustedSeed(&stateP->browserStylusDrbg, &stateP->browserStylusSeedActive,
                            BROWSER_STYLUS_SEED_FEATURE);
#endif
        PalmTlsDrbgClear(&stateP->drbg, sizeof(stateP->drbg));
        PalmTlsDrbgClear(&stateP->hostDrbg, sizeof(stateP->hostDrbg));
        PalmTlsDrbgClear(&stateP->browserStylusDrbg, sizeof(stateP->browserStylusDrbg));
        MemPtrFree(stateP);
        entryP->globalsP = 0;
    }
    return errNone;
}

Err PalmTlsLibSleep(UInt16 refNum)
{
    (void)refNum;
    return errNone;
}

Err PalmTlsLibWake(UInt16 refNum)
{
    (void)refNum;
    return errNone;
}

Err PalmTlsLibGetCapabilities(UInt16 refNum, UInt32 *capabilitiesP)
{
    UInt32 processor = 0;
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    LocalID databaseId;
    DmOpenRef databaseP = 0;
    if (capabilitiesP == 0) return sysErrParamErr;
    *capabilitiesP = InstalledProtocolCapabilities();
#ifdef PALM_TLS_ARM_RESIDENT
    if (stateP) stateP->installedProtocols = *capabilitiesP;
#endif
    *capabilitiesP |= PALM_TLS_CAP_EXACT_PEER | PALM_TLS_CAP_UNVERIFIED |
        PALM_TLS_CAP_CA_STORE | PALM_TLS_CAP_STREAMING |
        PALM_TLS_CAP_TIMINGS | PALM_TLS_CAP_SESSIONS |
        PALM_TLS_CAP_ENGINE_CACHE | PALM_TLS_CAP_RESUMPTION |
        PALM_TLS_CAP_COOPERATIVE_IO | PALM_TLS_CAP_VERIFY_PROFILE;
    if ((*capabilitiesP & PALM_TLS_CAP_TLS_1_3) != 0)
        *capabilitiesP |= PALM_TLS_CAP_HANDSHAKE_PROFILE | PALM_TLS_CAP_CONTEXT_REUSE |
            PALM_TLS_CAP_ECDHE_PROFILE | PALM_TLS_CAP_STARTUP_PROFILE | PALM_TLS_CAP_SIGNATURE_PROFILE |
            PALM_TLS_CAP_PINNED_CLIENT | PALM_TLS_CAP_STYLUS_SEED |
            PinnedRandomCapability(stateP);
    if ((*capabilitiesP & PALM_TLS_CAP_HOST_SEED) && HostRandomReady(stateP))
        *capabilitiesP |= PALM_TLS_CAP_HOST_RANDOM;
    if ((*capabilitiesP & PALM_TLS_CAP_BROWSER_STYLUS_SEED) && BrowserStylusReady(stateP))
        *capabilitiesP |= PALM_TLS_CAP_BROWSER_STYLUS_RANDOM;
    if (FtrGet(sysFtrCreator, sysFtrNumProcessorID, &processor) == errNone &&
        sysFtrNumProcessorIsARM(processor)) {
        UInt16 index;
        databaseId = DmFindDatabase(0, PALM_TLS_LIB_NAME);
        if (databaseId != 0)
            databaseP = DmOpenDatabase(0, databaseId, dmModeReadOnly);
        if (databaseP != 0) {
            index = DmFindResource(databaseP, 'armc', 1, 0);
            if (index != dmMaxRecordIndex) {
                if (stateP != 0 &&
                    stateP->armStatus == palmTlsArmSelfTestPassed)
                    *capabilitiesP |= PALM_TLS_CAP_NATIVE_ARM |
                        PALM_TLS_CAP_ARM_SELF_TESTED;
                else if (stateP != 0 &&
                    stateP->armStatus == palmTlsArmSelfTestFailed)
                    *capabilitiesP |= PALM_TLS_CAP_ARM_SELF_TESTED |
                        PALM_TLS_CAP_ARM_SELF_TEST_FAILED;
                else
                    *capabilitiesP |= PALM_TLS_CAP_NATIVE_ARM;
            }
            DmCloseDatabase(databaseP);
        }
    }
    return errNone;
}

Err PalmTlsLibRunSelfTest(UInt16 refNum, PalmTlsSelfTestResult *resultP)
{
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    UInt32 totalLoadTicks = 0;
    UInt32 totalTestTicks = 0;
    UInt32 capabilities = InstalledProtocolCapabilities();
    Boolean ranTest = false;
    UInt16 resultSize;
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    if (resultP == 0)
        return sysErrParamErr;
    resultSize = resultP->structSize;
    if (resultSize != PALM_TLS_SELF_TEST_RESULT_SIZE &&
        resultSize != PALM_TLS_SELF_TEST_PROFILE_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, resultSize, 0);
    resultP->structSize = resultSize;
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0) return sysErrParamErr;
    MemSet(&params, sizeof(params), 0);
    MemSet(&result, sizeof(result), 0);
    params.command = palmTlsEngineSelfTest;
    params.controlP = &stateP->engine.controls[0];
    if ((capabilities & PALM_TLS_CAP_TLS_1_2) != 0) {
        params.protocol = palmTlsProtocolTls12;
        PalmTlsExecute(stateP, &params, &result);
        ranTest = true;
        totalLoadTicks += result.loadTicks;
        totalTestTicks += result.transferTicks;
        resultP->tls12LoadTicks = result.loadTicks;
        resultP->tls12KeygenTicks = result.keygenTicks;
        resultP->tls12SharedTicks = result.sharedTicks;
        resultP->tls12VerifyTicks = result.verifyTicks;
        if (resultSize == PALM_TLS_SELF_TEST_PROFILE_RESULT_SIZE)
            MemMove(&((PalmTlsSelfTestProfileResult *)resultP)->tls12Verify,
                &result.verifyProfile, sizeof(result.verifyProfile));
        stateP->armStatus = result.armStatus;
    }
    if ((capabilities & PALM_TLS_CAP_TLS_1_3) != 0 &&
        (!ranTest || (result.status == palmTlsStatusOk &&
                      result.armStatus == palmTlsArmSelfTestPassed))) {
        MemSet(&result, sizeof(result), 0);
        params.controlP = &stateP->engine.controls[0];
        params.protocol = palmTlsProtocolTls13;
        PalmTlsExecute(stateP, &params, &result);
        ranTest = true;
        totalLoadTicks += result.loadTicks;
        totalTestTicks += result.transferTicks;
        resultP->tls13LoadTicks = result.loadTicks;
        resultP->tls13KeygenTicks = result.keygenTicks;
        resultP->tls13SharedTicks = result.sharedTicks;
        resultP->tls13VerifyTicks = result.verifyTicks;
        if (resultSize == PALM_TLS_SELF_TEST_PROFILE_RESULT_SIZE)
            MemMove(&((PalmTlsSelfTestProfileResult *)resultP)->tls13Verify,
                &result.verifyProfile, sizeof(result.verifyProfile));
    }
    if (!ranTest) return sysErrParamErr;
    stateP->armStatus = result.armStatus;
    resultP->status = result.status;
    resultP->armStatus = result.armStatus;
    resultP->tlsError = result.tlsError;
    resultP->platformError = result.platformError;
    resultP->loadTicks = totalLoadTicks;
    resultP->testTicks = totalTestTicks;
    return errNone;
}

Err PalmTlsLibExchange(UInt16 refNum, const PalmTlsExchangeParams *paramsP,
                       PalmTlsExchangeResult *resultP)
{
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    if (resultP == 0 ||
        resultP->structSize != PALM_TLS_EXCHANGE_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, sizeof(*resultP), 0);
    resultP->structSize = sizeof(*resultP);
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || paramsP == 0 ||
        !ValidCommonForState(stateP, paramsP->structSize,
            PALM_TLS_EXCHANGE_PARAMS_SIZE, paramsP->protocol,
            paramsP->verifyMode, paramsP->hostnameP, paramsP->trustedPeerP,
            paramsP->trustedPeerLength, paramsP->requestP,
            paramsP->requestLength, paramsP->timeoutTicks) ||
        paramsP->responseP == 0 || paramsP->responseCapacity == 0)
        return sysErrParamErr;

    MemSet(&params, sizeof(params), 0);
    MemSet(&result, sizeof(result), 0);
    params.command = palmTlsEngineExchange;
    params.controlP = &stateP->engine.controls[0];
    params.netRefNum = paramsP->netRefNum;
    params.socket = paramsP->socket;
    params.verifyMode = paramsP->verifyMode;
    params.protocol = paramsP->protocol;
    params.hostnameP = paramsP->hostnameP;
    params.trustedPeerP = paramsP->trustedPeerP;
    params.trustedPeerLength = paramsP->trustedPeerLength;
    params.requestP = paramsP->requestP;
    params.requestLength = paramsP->requestLength;
    params.responseP = paramsP->responseP;
    params.responseCapacity = paramsP->responseCapacity;
    params.responseLimit = paramsP->responseCapacity;
    params.timeoutTicks = paramsP->timeoutTicks;
    params.sessionId = NextSessionId(stateP);
    params.options = PALM_TLS_SESSION_ALLOW_RESUME;
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError != errNone
        ? result.netError : result.platformError;
    resultP->responseLength = result.responseLength;
    return errNone;
}

Err PalmTlsLibExchangeStream(UInt16 refNum,
    const PalmTlsStreamParams *paramsP, PalmTlsStreamResult *resultP)
{
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    UInt16 callerResultSize;
    if (resultP == 0) return sysErrParamErr;
    callerResultSize = resultP->structSize;
    if (callerResultSize != PALM_TLS_STREAM_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, PALM_TLS_STREAM_RESULT_SIZE, 0);
    resultP->structSize = PALM_TLS_STREAM_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || paramsP == 0 ||
        !ValidCommonForState(stateP, paramsP->structSize,
            PALM_TLS_STREAM_PARAMS_SIZE, paramsP->protocol,
            paramsP->verifyMode,
            paramsP->hostnameP, paramsP->trustedPeerP,
            paramsP->trustedPeerLength, paramsP->requestP,
            paramsP->requestLength, paramsP->timeoutTicks) ||
        paramsP->sinkProcP == 0 || paramsP->responseLimit == 0)
        return sysErrParamErr;

    MemSet(&params, sizeof(params), 0);
    MemSet(&result, sizeof(result), 0);
    params.command = palmTlsEngineExchange;
    params.controlP = &stateP->engine.controls[0];
    params.netRefNum = paramsP->netRefNum;
    params.socket = paramsP->socket;
    params.verifyMode = paramsP->verifyMode;
    params.protocol = paramsP->protocol;
    params.hostnameP = paramsP->hostnameP;
    params.trustedPeerP = paramsP->trustedPeerP;
    params.trustedPeerLength = paramsP->trustedPeerLength;
    params.requestP = paramsP->requestP;
    params.requestLength = paramsP->requestLength;
    params.sinkProcP = paramsP->sinkProcP;
    params.sinkContextP = paramsP->sinkContextP;
    params.responseLimit = paramsP->responseLimit;
    params.timeoutTicks = paramsP->timeoutTicks;
    params.sessionId = NextSessionId(stateP);
    params.options = PALM_TLS_SESSION_ALLOW_RESUME;
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError;
    resultP->platformError = result.platformError;
    resultP->sinkError = result.sinkError;
    resultP->responseLength = result.responseLength;
    resultP->loadTicks = result.loadTicks;
    resultP->handshakeTicks = result.handshakeTicks;
    resultP->transferTicks = result.transferTicks;
    return errNone;
}

Err PalmTlsLibSessionOpen(UInt16 refNum,
    const PalmTlsSessionOpenParams *paramsP,
    PalmTlsSessionOpenResult *resultP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    UInt16 resultSize;
    if (resultP == 0) return sysErrParamErr;
    resultSize = resultP->structSize;
    if (resultSize != PALM_TLS_SESSION_OPEN_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, PALM_TLS_SESSION_OPEN_RESULT_SIZE, 0);
    resultP->structSize = PALM_TLS_SESSION_OPEN_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || paramsP == 0 ||
        !ValidCommonForState(stateP, paramsP->structSize,
            PALM_TLS_SESSION_OPEN_PARAMS_SIZE, paramsP->protocol,
            paramsP->verifyMode, paramsP->hostnameP,
            paramsP->trustedPeerP, paramsP->trustedPeerLength,
            paramsP->hostnameP, 1, paramsP->timeoutTicks) ||
        (paramsP->options & ~(PALM_TLS_SESSION_ALLOW_RESUME |
            PALM_TLS_SESSION_COOPERATIVE | PALM_TLS_SESSION_PROFILE |
            PALM_TLS_SESSION_NO_CONTEXT_REUSE |
            PALM_TLS_SESSION_REQUIRE_HOST_RANDOM |
            PALM_TLS_SESSION_REQUIRE_STYLUS_RANDOM)) != 0)
        return sysErrParamErr;
    Boolean modern = paramsP->protocol == palmTlsProtocolModern;
    Boolean host = (paramsP->options & PALM_TLS_SESSION_REQUIRE_HOST_RANDOM) != 0;
    Boolean stylus = (paramsP->options & PALM_TLS_SESSION_REQUIRE_STYLUS_RANDOM) != 0;
    if ((host && stylus) || (!modern && (host || stylus)) ||
        (modern && paramsP->verifyMode != palmTlsVerifyCaStore))
        return sysErrParamErr;
    if (modern &&
        !(stylus ? BrowserStylusReady(stateP) : HostRandomReady(stateP))) {
        resultP->status = palmTlsStatusRandomUnavailable;
        return errNone;
    }
    MemSet(&params, sizeof(params), 0);
    params.command = palmTlsEngineSessionOpen;
    params.controlP = &stateP->engine.controls[0];
    params.netRefNum = paramsP->netRefNum;
    params.socket = paramsP->socket;
    params.verifyMode = paramsP->verifyMode;
    params.protocol = paramsP->protocol;
    params.hostnameP = paramsP->hostnameP;
    params.trustedPeerP = paramsP->trustedPeerP;
    params.trustedPeerLength = paramsP->trustedPeerLength;
    params.timeoutTicks = paramsP->timeoutTicks;
    params.options = paramsP->options;
    if (stylus) {
        params.options &= ~PALM_TLS_SESSION_ALLOW_RESUME;
        params.options |= PALM_TLS_SESSION_NO_CONTEXT_REUSE;
    } else if (modern) params.options |= PALM_TLS_SESSION_REQUIRE_HOST_RANDOM;
    params.sessionId = NextSessionId(stateP);
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError;
    resultP->platformError = result.platformError;
    resultP->sessionReused = result.sessionReused;
    resultP->sessionId = result.sessionId;
    resultP->loadTicks = result.loadTicks;
    resultP->handshakeTicks = result.handshakeTicks;
    return errNone;
}

Err PalmTlsLibSessionOpenEx(UInt16 refNum,
    const PalmTlsPinnedSessionParams *paramsP,
    PalmTlsSessionOpenResult *resultP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    if (!resultP || resultP->structSize != PALM_TLS_SESSION_OPEN_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, sizeof(*resultP), 0);
    resultP->structSize = PALM_TLS_SESSION_OPEN_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (!stateP || !paramsP ||
        paramsP->structSize != PALM_TLS_PINNED_SESSION_PARAMS_SIZE ||
        !paramsP->certificateP || !paramsP->certificateLength ||
        paramsP->certificateLength > PALM_TLS_IDENTITY_CERT_MAX ||
        !paramsP->privateKeyP || !paramsP->privateKeyLength ||
        paramsP->privateKeyLength > PALM_TLS_IDENTITY_KEY_MAX ||
        !paramsP->peerFingerprintP || !paramsP->alpnP ||
        !paramsP->alpnP[0] || StrLen(paramsP->alpnP) > 255 ||
        StrChr(paramsP->alpnP, ',') || paramsP->timeoutTicks <= 0 ||
        (paramsP->options & ~(PALM_TLS_SESSION_COOPERATIVE |
            PALM_TLS_SESSION_PROFILE | PALM_TLS_SESSION_NO_CONTEXT_REUSE)))
        return sysErrParamErr;
    if (!ProtocolAvailable(palmTlsProtocolTls13)) {
        resultP->status = palmTlsStatusResourceMissing;
        return errNone;
    }
    if (!PinnedRandomCapability(stateP)) {
        resultP->status = palmTlsStatusRandomUnavailable;
        return errNone;
    }
    MemSet(&params, sizeof(params), 0);
    params.command = palmTlsEngineSessionOpen;
    params.protocol = palmTlsProtocolTls13;
    params.netRefNum = paramsP->netRefNum;
    params.socket = paramsP->socket;
    params.hostnameP = "";
    params.timeoutTicks = paramsP->timeoutTicks;
    params.options = paramsP->options | PALM_TLS_SESSION_NO_CONTEXT_REUSE;
    params.sessionId = NextSessionId(stateP);
    params.pinnedP = paramsP;
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError;
    resultP->platformError = result.platformError;
    resultP->sessionId = result.sessionId;
    resultP->loadTicks = result.loadTicks;
    resultP->handshakeTicks = result.handshakeTicks;
    return errNone;
}

Err PalmTlsLibGenerateIdentity(UInt16 refNum,
    const PalmTlsIdentityParams *paramsP, PalmTlsIdentityResult *resultP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    if (!resultP || resultP->structSize != PALM_TLS_IDENTITY_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, sizeof(*resultP), 0);
    resultP->structSize = PALM_TLS_IDENTITY_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (!stateP || !paramsP ||
        paramsP->structSize != PALM_TLS_IDENTITY_PARAMS_SIZE ||
        !paramsP->commonNameP || !paramsP->commonNameP[0] ||
        StrLen(paramsP->commonNameP) > 63 || !paramsP->certificateP ||
        !paramsP->certificateCapacity ||
        paramsP->certificateCapacity > PALM_TLS_IDENTITY_CERT_MAX ||
        !paramsP->privateKeyP || !paramsP->privateKeyCapacity ||
        paramsP->privateKeyCapacity > PALM_TLS_IDENTITY_KEY_MAX)
        return sysErrParamErr;
    if (!ProtocolAvailable(palmTlsProtocolTls13)) {
        resultP->status = palmTlsStatusResourceMissing;
        return errNone;
    }
    if (!PinnedRandomCapability(stateP)) {
        resultP->status = palmTlsStatusRandomUnavailable;
        return errNone;
    }
    MemSet(&params, sizeof(params), 0);
    params.command = palmTlsEngineGenerateIdentity;
    params.protocol = palmTlsProtocolTls13;
    params.identityP = paramsP;
    params.identityResultP = resultP;
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    return errNone;
}

Err PalmTlsLibSeedFromStylus(UInt16 refNum, const PalmTlsStylusSample *samplesP,
    UInt16 count, UInt16 *statusP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    if (!stateP || !samplesP || !statusP || count > PALM_TLS_STYLUS_MAX_POINTS)
        return sysErrParamErr;
#ifndef PALM_TLS_INSECURE_TEST_RANDOM
    if (InstalledProtocolCapabilities() & PALM_TLS_CAP_BROWSER_STYLUS_SEED) {
        PalmTlsEngineParams params;
        PalmTlsEngineResult result;
        UInt8 seed[PALM_TLS_DRBG_SEED_SIZE];
        MemSet(&params, sizeof(params), 0);
        params.protocol = palmTlsProtocolModern;
        params.command = palmTlsEngineSeedFromStylus;
        params.requestP = samplesP;
        params.requestLength = count;
        params.responseP = seed;
        params.responseCapacity = sizeof(seed);
        PalmTlsExecute(stateP, &params, &result);
        if (result.status == palmTlsStatusOk) {
            if (UseSavedSeed(stateP, &stateP->browserStylusDrbg, BROWSER_STYLUS_SEED_FEATURE,
                    palmTlsProtocolModern, seed)) {
                stateP->triedBrowserStylusSeed = true;
                stateP->browserStylusSeedActive = true;
            } else result.status = palmTlsStatusRandomUnavailable;
        }
        PalmTlsDrbgClear(seed, sizeof(seed));
        *statusP = result.status;
        return errNone;
    }
#endif
    if (!ProtocolAvailable(palmTlsProtocolTls13)) {
        *statusP = palmTlsStatusResourceMissing;
        return errNone;
    }
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    MemSet(&params, sizeof(params), 0);
    params.protocol = palmTlsProtocolTls13;
    params.command = palmTlsEngineSeedFromStylus;
    params.requestP = samplesP;
    params.requestLength = count;
    PalmTlsExecute(stateP, &params, &result);
    if (result.status == palmTlsStatusOk) {
#ifdef PALM_TLS_INSECURE_TEST_RANDOM
        stateP->stylusSeed = true;
#else
        stateP->triedSavedSeed = true;
        stateP->stylusSeed = UseSavedSeed(stateP, &stateP->drbg, SEED_FEATURE,
            palmTlsProtocolTls13, stateP->drbg.seed);
        if (!stateP->stylusSeed) {
            PalmTlsDrbgClear(&stateP->drbg, sizeof(stateP->drbg));
            result.status = palmTlsStatusRandomUnavailable;
        }
#endif
    }
    *statusP = result.status;
    return errNone;
}

Err PalmTlsLibSeedFromHost(UInt16 refNum, const UInt8 *seedP,
    UInt16 length, UInt16 *statusP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    if (!stateP || !seedP || !statusP || length != PALM_TLS_HOST_SEED_SIZE)
        return sysErrParamErr;
    *statusP = palmTlsStatusRandomUnavailable;
#ifndef PALM_TLS_INSECURE_TEST_RANDOM
    if ((InstalledProtocolCapabilities() & PALM_TLS_CAP_HOST_SEED) == 0) {
        *statusP = palmTlsStatusResourceMissing;
        return errNone;
    }
    if (HasLiveSessions(stateP)) {
        *statusP = palmTlsStatusBusy;
        return errNone;
    }
    UInt8 difference = 0;
    for (UInt16 index = 1; index < length; index++)
        difference |= seedP[index] ^ seedP[0];
    if (difference == 0) return sysErrParamErr;
    if (UseSavedSeed(stateP, &stateP->hostDrbg, HOST_SEED_FEATURE,
            palmTlsProtocolModern, seedP)) {
        stateP->triedHostSeed = true;
        stateP->hostSeedActive = true;
        *statusP = palmTlsStatusOk;
    }
#endif
    return errNone;
}

Err PalmTlsLibGetSessionProtocol(UInt16 refNum, UInt32 sessionId,
    UInt16 *protocolP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    if (!stateP || !sessionId || !protocolP) return sysErrParamErr;
    for (UInt16 index = 0; index < PALM_TLS_MAX_SESSIONS; index++) {
        const PalmTlsEngineControl *controlP = &stateP->engine.controls[index];
        if (controlP->active && controlP->sessionId == sessionId) {
            *protocolP = controlP->negotiatedProtocol;
            return errNone;
        }
    }
    return sysErrParamErr;
}

static Err SessionIo(UInt16 refNum, const PalmTlsSessionIoParams *paramsP,
                     PalmTlsSessionIoResult *resultP, UInt16 command)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    UInt16 resultSize;
    if (resultP == 0) return sysErrParamErr;
    resultSize = resultP->structSize;
    if (resultSize != PALM_TLS_SESSION_IO_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, PALM_TLS_SESSION_IO_RESULT_SIZE, 0);
    resultP->structSize = PALM_TLS_SESSION_IO_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || paramsP == 0 ||
        paramsP->structSize != PALM_TLS_SESSION_IO_PARAMS_SIZE ||
        paramsP->sessionId == 0 || paramsP->bufferP == 0 ||
        paramsP->length == 0 || paramsP->timeoutTicks <= 0)
        return sysErrParamErr;
    MemSet(&params, sizeof(params), 0);
    params.command = command;
    params.controlP = &stateP->engine.controls[0];
    params.protocol = stateP->engine.protocol;
    params.sessionId = paramsP->sessionId;
    params.timeoutTicks = paramsP->timeoutTicks;
    params.options = paramsP->options;
    if ((params.options & ~PALM_TLS_IO_COOPERATIVE) != 0)
        return sysErrParamErr;
    if (command == palmTlsEngineSessionWrite) {
        params.requestP = paramsP->bufferP;
        params.requestLength = paramsP->length;
    } else {
        params.responseP = paramsP->bufferP;
        params.responseCapacity = paramsP->length;
    }
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError;
    resultP->platformError = result.platformError;
    resultP->transferred = result.responseLength;
    return errNone;
}

Err PalmTlsLibSessionWrite(UInt16 refNum,
    const PalmTlsSessionIoParams *paramsP, PalmTlsSessionIoResult *resultP)
{
    return SessionIo(refNum, paramsP, resultP, palmTlsEngineSessionWrite);
}

Err PalmTlsLibSessionRead(UInt16 refNum,
    const PalmTlsSessionIoParams *paramsP, PalmTlsSessionIoResult *resultP)
{
    return SessionIo(refNum, paramsP, resultP, palmTlsEngineSessionRead);
}

Err PalmTlsLibSessionHandshake(UInt16 refNum,
    const PalmTlsSessionIoParams *paramsP, PalmTlsSessionOpenResult *resultP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    UInt16 resultSize;
    if (resultP == 0) return sysErrParamErr;
    resultSize = resultP->structSize;
    if (resultSize != PALM_TLS_SESSION_OPEN_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, PALM_TLS_SESSION_OPEN_RESULT_SIZE, 0);
    resultP->structSize = PALM_TLS_SESSION_OPEN_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || paramsP == 0 ||
        paramsP->structSize != PALM_TLS_SESSION_IO_PARAMS_SIZE ||
        paramsP->sessionId == 0 || paramsP->timeoutTicks <= 0)
        return sysErrParamErr;
    MemSet(&params, sizeof(params), 0);
    params.command = palmTlsEngineSessionHandshake;
    params.controlP = &stateP->engine.controls[0];
    params.protocol = stateP->engine.protocol;
    params.sessionId = paramsP->sessionId;
    params.timeoutTicks = paramsP->timeoutTicks;
    params.options = PALM_TLS_SESSION_COOPERATIVE;
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError;
    resultP->platformError = result.platformError;
    resultP->sessionReused = result.sessionReused;
    resultP->sessionId = result.sessionId;
    resultP->handshakeTicks = result.handshakeTicks;
    return errNone;
}

Err PalmTlsLibSessionClose(UInt16 refNum, UInt32 sessionId,
    PalmTlsSessionIoResult *resultP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    UInt16 resultSize;
    if (resultP == 0) return sysErrParamErr;
    resultSize = resultP->structSize;
    if (resultSize != PALM_TLS_SESSION_IO_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, PALM_TLS_SESSION_IO_RESULT_SIZE, 0);
    resultP->structSize = PALM_TLS_SESSION_IO_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || !stateP->engine.loaded || sessionId == 0)
        return sysErrParamErr;
    MemSet(&params, sizeof(params), 0);
    params.command = palmTlsEngineSessionClose;
    params.controlP = &stateP->engine.controls[0];
    params.protocol = stateP->engine.protocol;
    params.sessionId = sessionId;
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError;
    resultP->platformError = result.platformError;
    return errNone;
}

Err PalmTlsLibSessionCancel(UInt16 refNum, UInt32 sessionId,
    PalmTlsSessionIoResult *resultP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    UInt16 resultSize;
    if (resultP == 0) return sysErrParamErr;
    resultSize = resultP->structSize;
    if (resultSize != PALM_TLS_SESSION_IO_RESULT_SIZE)
        return sysErrParamErr;
    MemSet(resultP, PALM_TLS_SESSION_IO_RESULT_SIZE, 0);
    resultP->structSize = PALM_TLS_SESSION_IO_RESULT_SIZE;
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || !stateP->engine.loaded || sessionId == 0)
        return sysErrParamErr;
    MemSet(&params, sizeof(params), 0);
    params.command = palmTlsEngineSessionCancel;
    params.controlP = &stateP->engine.controls[0];
    params.protocol = stateP->engine.protocol;
    params.sessionId = sessionId;
    PalmTlsExecute(stateP, &params, &result);
    resultP->status = result.status;
    resultP->tlsError = result.tlsError;
    resultP->netError = result.netError;
    resultP->platformError = result.platformError;
    return errNone;
}

Err PalmTlsLibPurgeCache(UInt16 refNum)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    if (stateP == 0) return sysErrParamErr;
    /*
     * Purging is also the recovery path for an application that lost
     * ownership of an opening or active session after a failed close/cancel.
     * PalmTlsUnloadEngine shuts that session down before releasing the engine,
     * so leaving a poisoned engine resident here only makes every later open
     * report palmTlsStatusBusy.
     */
    PalmTlsUnloadEngine(stateP);
    return errNone;
}

Err PalmTlsLibGetSessionProfile(UInt16 refNum, unsigned long sessionId,
    PalmTlsSessionProfile *resultP)
{
    PalmTlsLibraryState *stateP = LibraryState(refNum);
    PalmTlsEngineParams params;
    PalmTlsEngineResult result;
    UInt16 size;
    if (!resultP || (resultP->structSize != PALM_TLS_SESSION_PROFILE_SIZE &&
        resultP->structSize != PALM_TLS_SESSION_ECDHE_PROFILE_SIZE &&
        resultP->structSize != PALM_TLS_SESSION_STARTUP_PROFILE_SIZE &&
        resultP->structSize != PALM_TLS_SESSION_SIGNATURE_PROFILE_SIZE &&
        resultP->structSize != PALM_TLS_SESSION_SIGNATURE_SOURCE_PROFILE_SIZE))
        return sysErrParamErr;
    size = resultP->structSize;
    MemSet(resultP, size, 0);
    resultP->structSize = size;
    resultP->status = palmTlsStatusBadParameter;
    if (!stateP || !stateP->engine.loaded || !sessionId) return sysErrParamErr;
    MemSet(&params, sizeof(params), 0);
    params.command = palmTlsEngineGetProfile;
    params.protocol = stateP->engine.protocol;
    params.sessionId = sessionId;
    params.responseP = resultP;
    params.responseCapacity = size;
    PalmTlsExecute(stateP, &params, &result);
    if (result.status != palmTlsStatusOk) resultP->status = result.status;
    return errNone;
}
