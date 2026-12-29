#include <PalmOS.h>
#include <PceNativeCall.h>

#define PALMOS 1
#define PALM_TLS_LIB_BUILD 1
#include "tls_internal.h"
#include "tls_segments.h"
#ifdef PALM_TLS_ARM_RESIDENT
#include "tls_arm_compat.h"
#include "../arm/armlet_abi.h"
#endif

typedef UInt16 (*PalmTlsEntryProc)(const PalmTlsEngineParams *,
                                   PalmTlsEngineResult *);

typedef struct PalmTlsRelocation {
    UInt16 sourceSegment;
    UInt32 sourceOffset;
} PalmTlsRelocation;

#ifdef PALM_TLS_ARM_RESIDENT
/* Under PACE a Palm trap is much cheaper than a byte loop. Keep the
 * sizes dynamic to prevent conversion to PC-relative libc calls outside
 * the resident segment, even with interprocedural optimization. */
static void __attribute__((noipa)) ClearResult(void *resultP, UInt32 size)
{
    MemSet(resultP, size, 0);
}

static void __attribute__((noipa)) CopyParams(void *destP, const void *sourceP,
                                               UInt32 size)
{
    MemMove(destP, sourceP, size);
}
#else
/* Keep this in the resident library segment. GCC can turn a fixed-size
 * MemSet call into a PC-relative libc call, but the TLS engines and resident
 * library are relocated independently. */
static void __attribute__((noinline, optimize("O0")))
ClearEngineResult(PalmTlsEngineResult *resultP)
{
    volatile UInt8 *byteP = (volatile UInt8 *)resultP;
    UInt16 remaining = sizeof(*resultP);
    while (remaining-- != 0) *byteP++ = 0;
}

static void __attribute__((noinline, optimize("O0")))
CopyEngineParams(PalmTlsEngineParams *targetP,
                 const PalmTlsEngineParams *sourceP)
{
    volatile UInt8 *targetByteP = (volatile UInt8 *)targetP;
    const volatile UInt8 *sourceByteP = (const volatile UInt8 *)sourceP;
    UInt16 remaining = sizeof(*targetP);
    while (remaining-- != 0) *targetByteP++ = *sourceByteP++;
}
#endif

static MemHandle GetLibraryResource(DmOpenRef libraryDbP, DmResType type,
                                    DmResID id)
{
    UInt16 index = DmFindResource(libraryDbP, type, id, 0);
    if (index == dmMaxRecordIndex) return 0;
    return DmGetResourceIndex(libraryDbP, index);
}

_Static_assert(PALM_TLS_SEGMENT_COUNT == 5 &&
    PALM_TLS2_LINK_BASE == 0x11000000UL && PALM_TLS3_LINK_BASE == 0x12000000UL &&
    PALM_TLS4_LINK_BASE == 0x13000000UL && PALM_TLS5_LINK_BASE == 0x14000000UL &&
    PALM_TLS6_LINK_BASE == 0x15000000UL &&
    PALM_TLS_SEGMENT_LINK_LIMIT == 0x10000UL, "loader bank layout changed");

/* The five link banks occupy slots 1 through 5 of 0x10-0x17.
 * Leave unused and absent banks at a delta of zero. */
static void RuntimeDeltas(UInt32 *deltas, UInt8 **segments)
{
    UInt16 index;
    for (index = 0; index < 8; index++) deltas[index] = 0;
    for (index = 0; index < PALM_TLS_SEGMENT_COUNT; index++) {
        if (segments[index])
            deltas[index + 1] = (UInt32)segments[index] -
                (((UInt32)index + 0x11UL) << 24);
    }
}

static UInt32 RuntimeAddress(UInt32 linkedAddress, const UInt32 *deltas)
{
    if ((linkedAddress & 0xf8ff0000UL) == 0x10000000UL)
        return linkedAddress + deltas[(UInt16)(linkedAddress >> 24) & 7U];
    return linkedAddress;
}

static Boolean CopySegment(MemHandle *sourceHP, UInt8 *destP, UInt32 size,
                           Boolean storage, PalmTlsEngineResult *resultP)
{
    MemHandle sourceH = *sourceHP;
    const void *sourceP = MemHandleLock(sourceH);
    if (sourceP == 0) {
        resultP->status = palmTlsStatusResourceMissing;
        return false;
    }
    Err error = errNone;
    if (storage)
        error = DmWrite(destP, 0, sourceP, size);
    else
        MemMove(destP, sourceP, size);
    MemHandleUnlock(sourceH);
    DmReleaseResource(sourceH);
    *sourceHP = 0;
    if (error != errNone) {
        resultP->status = palmTlsStatusNoMemory;
        resultP->platformError = error;
        return false;
    }
    return true;
}

static const UInt8 *RelocateLegacyRun(const UInt8 *cursorP, const UInt8 *endP,
                                      UInt8 *scratchP, UInt32 size,
                                      const UInt32 *deltas)
{
    const PalmTlsRelocation *entryP = (const PalmTlsRelocation *)cursorP;
    UInt16 segment = entryP->sourceSegment;
    do {
        UInt32 offset = entryP->sourceOffset;
        if ((offset & 1U) || offset > size - sizeof(UInt32)) return 0;
        UInt32 *wordP = (UInt32 *)(scratchP + offset);
        *wordP = RuntimeAddress(*wordP, deltas);
        entryP++;
    } while ((const UInt8 *)entryP < endP && entryP->sourceSegment == segment);
    return (const UInt8 *)entryP;
}

#ifdef PALM_TLS_ARM_RESIDENT
static UInt32 RelocateBankNative(NativeFuncType *entryP, UInt8 *scratchP,
    UInt32 size, const UInt16 *groupsP, UInt32 words, UInt8 **segments)
{
    struct {
        UInt8 version, mode, reserved, command;
        UInt8 *scratchP;
        UInt32 size;
        const UInt16 *groupsP;
        UInt32 words;
        UInt8 **segments;
    } request;
    _Static_assert(sizeof(request) == 24 &&
        PALM_TLS_SEGMENT_COUNT == PALM_TLS_ARMLET_RELOC_BANKS,
        "native relocation request layout");
    request.version = PALM_TLS_ARMLET_VERSION;
    request.mode = PALM_TLS_ARMLET_RELOC_BANK;
    request.reserved = 0;
    request.command = PALM_TLS_ARMLET_COMMAND_RELOCATE;
    request.scratchP = scratchP;
    request.size = size;
    request.groupsP = groupsP;
    request.words = words;
    request.segments = segments;
    return PceNativeCall(entryP, &request);
}

/* The engine hasn't initialized its crypto bridge yet. Qualify this
 * loader command independently before giving it any executable bytes. */
static Boolean CheckRelocator(NativeFuncType *entryP)
{
    UInt16 groups[6];
    UInt16 words[5];
    UInt8 *segments[PALM_TLS_SEGMENT_COUNT];
    segments[0] = (UInt8 *)0x12340004UL;
    segments[1] = segments[2] = segments[3] = NULL;
    segments[4] = (UInt8 *)0x23450004UL;
    groups[0] = 0; groups[1] = 1; groups[2] = 0;
    groups[3] = 4; groups[4] = 1; groups[5] = 3;
    words[0] = 0x1100;
    words[1] = 0xfffe;
    words[2] = 0x5678;
    words[3] = 0x1500;
    words[4] = 2;
    return RelocateBankNative(entryP, (UInt8 *)words, sizeof(words), groups,
        6, segments) == PALM_TLS_ARMLET_SUCCESS &&
        words[0] == 0x1235 && words[1] == 2 && words[2] == 0x5678 &&
        words[3] == 0x2345 && words[4] == 6;
}
#endif

/* V2 groups source offsets by target bank at build time. Each offset is
 * in halfwords, so a single bounds check also guarantees Palm alignment. */
static const UInt8 *RelocateBank(const UInt8 *cursorP, const UInt8 *endP,
                                 UInt8 *scratchP, UInt32 size, UInt8 **segments,
                                 NativeFuncType *entryP)
{
    (void)entryP;
    if (endP - cursorP < 4) return 0;
    const UInt16 *blockP = (const UInt16 *)cursorP;
    UInt16 words = blockP[1];
    if (!words || 2UL * words > (UInt32)(endP - cursorP - 4)) return 0;
    const UInt16 *groupP = blockP + 2;
    const UInt16 *blockEndP = groupP + words;
#ifdef PALM_TLS_ARM_RESIDENT
    if (entryP) {
        /* Cross PACE once per source bank. Never retry a failed native
         * call on a partially modified scratch copy. */
        if (RelocateBankNative(entryP, scratchP, size, groupP, words,
                               segments) != PALM_TLS_ARMLET_SUCCESS)
            return 0;
        return (const UInt8 *)blockEndP;
    }
#endif
    UInt32 lastHalfword = (size - sizeof(UInt32)) / 2;
    while (groupP < blockEndP) {
        if (blockEndP - groupP < 2) return 0;
        UInt16 target = *groupP++;
        UInt16 count = *groupP++;
        if (target >= PALM_TLS_SEGMENT_COUNT || !segments[target] ||
            !count || count > blockEndP - groupP) return 0;
        UInt32 base = (UInt32)segments[target];
        do {
            UInt16 offset = *groupP++;
            if (offset > lastHalfword) return 0;
            UInt32 *wordP = (UInt32 *)(scratchP + 2UL * offset);
            *wordP = base + (UInt16)*wordP;
        } while (--count);
    }
    return (const UInt8 *)blockEndP;
}

static Boolean ApplyRelocations(const UInt8 *relocationsP, UInt32 relocSize,
                                UInt8 **segments, const UInt32 *segmentSizes,
                                MemHandle *sourceHandles,
                                PalmTlsEngineResult *resultP, NativeFuncType *entryP)
{
    const UInt16 *headerP = (const UInt16 *)relocationsP;
    UInt32 deltas[8];

    if (relocSize < 4) return false;
    UInt16 version = headerP[0];
    UInt32 payloadSize = (UInt32)headerP[1];
    if (version == PALM_TLS_RELOC_LEGACY_VERSION)
        payloadSize *= sizeof(PalmTlsRelocation);
    else if (version == PALM_TLS_RELOC_VERSION)
        payloadSize *= sizeof(UInt16);
    else
        return false;
    if (payloadSize > relocSize - 4 ||
        (version == PALM_TLS_RELOC_VERSION && payloadSize != relocSize - 4))
        return false;
    const UInt8 *cursorP = relocationsP + 4;
    const UInt8 *endP = cursorP + payloadSize;
    if (version == PALM_TLS_RELOC_LEGACY_VERSION) RuntimeDeltas(deltas, segments);

    /* Relocate the source in scratch before the first storage write.
     * For an ungrouped table, later runs start with the relocated copy. */
    while (cursorP < endP) {
        UInt16 segment = *(const UInt16 *)cursorP;
        if (segment >= PALM_TLS_SEGMENT_COUNT || !segments[segment])
            return false;
        UInt32 size = segmentSizes[segment];
        if (size < sizeof(UInt32)) return false;
        Boolean storage = segment != PALM_TLS_WRITABLE_SEGMENT;
        UInt8 *scratchP = segments[segment];
        if (storage) {
            scratchP = (UInt8 *)MemPtrNew(size);
            if (!scratchP) return false;
        }
        if (sourceHandles[segment]) {
            if (!CopySegment(&sourceHandles[segment], scratchP, size, false, resultP)) {
                if (storage) MemPtrFree(scratchP);
                return false;
            }
        } else if (storage) {
            MemMove(scratchP, segments[segment], size);
        }
        if (version == PALM_TLS_RELOC_VERSION)
            cursorP = RelocateBank(cursorP, endP, scratchP, size, segments, entryP);
        else
            cursorP = RelocateLegacyRun(cursorP, endP, scratchP, size, deltas);
        if (!cursorP) {
            if (storage) MemPtrFree(scratchP);
            return false;
        }
        if (storage) {
            Boolean written = DmWrite(segments[segment], 0, scratchP, size) == errNone;
            MemPtrFree(scratchP);
            if (!written) return false;
        }
    }
    for (UInt16 segment = 0; segment < PALM_TLS_SEGMENT_COUNT; segment++) {
        if (segments[segment] && sourceHandles[segment] &&
            !CopySegment(&sourceHandles[segment], segments[segment], segmentSizes[segment],
                         segment != PALM_TLS_WRITABLE_SEGMENT, resultP))
            return false;
    }
    return true;
}

void PalmTlsUnloadEngine(PalmTlsLibraryState *stateP)
{
    PalmTlsLoadedEngine *engineP;
    UInt16 index;
    if (stateP == 0) return;
    engineP = &stateP->engine;
    if (engineP->loaded && engineP->segments[0] != 0) {
        for (index = PALM_TLS_MAX_SESSIONS; index > 0; index--) {
            UInt16 slot = index - 1;
            PalmTlsEngineParams params;
            PalmTlsEngineResult result;
            MemSet(&params, sizeof(params), 0);
            MemSet(&result, sizeof(result), 0);
            params.command = palmTlsEngineShutdown;
            params.controlP = &engineP->controls[slot];
            if (slot != 0)
                params.options = PALM_TLS_ENGINE_CONTROL_ONLY;
            ((PalmTlsEntryProc)engineP->segments[0])(&params, &result);
        }
    }
    for (index = PALM_TLS_SEGMENT_COUNT; index > 0; index--) {
        UInt16 slot = index - 1;
        if (engineP->segmentHandles[slot]) {
            if (engineP->segments[slot]) MemHandleUnlock(engineP->segmentHandles[slot]);
            if (slot == PALM_TLS_WRITABLE_SEGMENT)
                MemHandleFree(engineP->segmentHandles[slot]);
            else
                DmReleaseResource(engineP->segmentHandles[slot]);
        } else if (engineP->segments[slot]) {
            FtrPtrFree(PALM_TLS_LIB_CREATOR, PALM_TLS_CODE_FEATURE_FIRST + slot);
        }
    }
    if (engineP->workDbP != 0) DmCloseDatabase(engineP->workDbP);
    if (engineP->workDbID != 0) DmDeleteDatabase(0, engineP->workDbID);
    MemSet(engineP, sizeof(*engineP), 0);
}

/* Feature pointer storage is executable on Palm OS and survives application
 * switches. Keep the resource database path for devices that cannot supply
 * a storage-heap feature. Both paths use DmWrite for relocated code. */
static UInt8 *NewCodeFeature(UInt16 index, UInt32 size)
{
    UInt16 feature = PALM_TLS_CODE_FEATURE_FIRST + index;
    UInt32 oldValue;
    void *codeP = NULL;
    if (FtrGet(PALM_TLS_LIB_CREATOR, feature, &oldValue) == errNone &&
        FtrPtrFree(PALM_TLS_LIB_CREATOR, feature) != errNone) return NULL;
    if (FtrPtrNew(PALM_TLS_LIB_CREATOR, feature, size, &codeP) != errNone)
        return NULL;
    if (MemHeapDynamic(MemPtrHeapID(codeP))) {
        FtrPtrFree(PALM_TLS_LIB_CREATOR, feature);
        return NULL;
    }
    return codeP;
}

/* Commit to one storage backend per engine. Release partial feature
 * allocations before opening the fallback database. */
static Boolean AllocateCodeFeatures(PalmTlsLoadedEngine *engineP,
                                    const UInt32 *sizes, UInt16 count)
{
    for (UInt16 i = 0; i < count; i++) {
        if (i == PALM_TLS_WRITABLE_SEGMENT) continue;
        engineP->segments[i] = NewCodeFeature(i, sizes[i]);
        if (!engineP->segments[i]) {
            while (i > 0) {
                --i;
                if (engineP->segments[i]) {
                    FtrPtrFree(PALM_TLS_LIB_CREATOR, PALM_TLS_CODE_FEATURE_FIRST + i);
                    engineP->segments[i] = NULL;
                }
            }
            return false;
        }
    }
    return true;
}

/* An interrupted older loader can leave its work database in storage even
 * when the new engine fits entirely in features. Only reclaim our own DB. */
static void RemoveOrphanedWorkDatabase(void)
{
    LocalID id = DmFindDatabase(0, PALM_TLS_WORK_DB_NAME);
    UInt32 type, creator;
    if (id && DmDatabaseInfo(0, id, NULL, NULL, NULL, NULL, NULL, NULL,
            NULL, NULL, NULL, &type, &creator) == errNone &&
        type == 'data' && creator == PALM_TLS_LIB_CREATOR)
        DmDeleteDatabase(0, id);
}

static Boolean OpenWorkDatabase(PalmTlsLoadedEngine *engineP,
                                PalmTlsEngineResult *resultP)
{
    resultP->platformError = DmCreateDatabase(0, PALM_TLS_WORK_DB_NAME,
        PALM_TLS_LIB_CREATOR, 'data', true);
    if (resultP->platformError != errNone) {
        resultP->status = palmTlsStatusNoMemory;
        return false;
    }
    engineP->workDbID = DmFindDatabase(0, PALM_TLS_WORK_DB_NAME);
    engineP->workDbP = DmOpenDBNoOverlay(0, engineP->workDbID, dmModeReadWrite | dmModeLeaveOpen);
    if (engineP->workDbP == 0) {
        resultP->status = palmTlsStatusNoMemory;
        resultP->platformError = DmGetLastErr();
        return false;
    }

    return true;
}

#ifdef PALM_TLS_ARM_RESIDENT
/* Keep cold loader scratch and native requests off the session I/O stack. */
__attribute__((noinline))
#endif
static Boolean LoadEngine(PalmTlsLibraryState *stateP, UInt16 protocol,
                          UInt32 options, PalmTlsEngineResult *resultP)
{
    MemHandle resourceHandles[PALM_TLS_SEGMENT_COUNT];
    UInt32 segmentSizes[PALM_TLS_SEGMENT_COUNT];
    UInt16 segmentCount = protocol == palmTlsProtocolTls13 ?
        PALM_TLS_SEGMENT_COUNT : PALM_TLS_LEGACY_SEGMENT_COUNT;
    MemHandle relocH = 0;
    NativeFuncType *entryP = NULL;
    const UInt8 *relocationsP = 0;
    DmOpenRef libraryDbP = 0;
    LocalID libraryDbID;
    DmResID firstSegmentId;
    DmResID relocId;
    UInt16 index;
    UInt32 loadStart = TimGetTicks();
    UInt32 cursor = loadStart, now;
    Boolean profile = (options & PALM_TLS_SESSION_PROFILE) != 0;
    PalmTlsLoadedEngine *engineP = &stateP->engine;

    for (index = 0; index < PALM_TLS_SEGMENT_COUNT; index++)
        resourceHandles[index] = 0;

    if (protocol == palmTlsProtocolTls11) {
        firstSegmentId = PALM_TLS11_SEGMENT_FIRST_ID;
        relocId = PALM_TLS11_RELOC_ID;
    } else if (protocol == palmTlsProtocolTls13) {
        firstSegmentId = PALM_TLS13_SEGMENT_FIRST_ID;
        relocId = PALM_TLS13_RELOC_ID;
    } else {
        firstSegmentId = PALM_TLS12_SEGMENT_FIRST_ID;
        relocId = PALM_TLS12_RELOC_ID;
    }

    libraryDbID = DmFindDatabase(0, PALM_TLS_LIB_NAME);
    if (libraryDbID == 0) {
        resultP->status = palmTlsStatusResourceMissing;
        goto cleanup;
    }
    /* Only the library's own executable resources belong in this engine.
     * The native bridge may retain this open reference until shutdown. */
    libraryDbP = DmOpenDBNoOverlay(0, libraryDbID, dmModeReadOnly | dmModeLeaveOpen);
    if (libraryDbP == 0) {
        resultP->status = palmTlsStatusResourceMissing;
        goto cleanup;
    }
    if (protocol == palmTlsProtocolModern ||
        ((protocol == palmTlsProtocolTls12 || protocol == palmTlsProtocolTls13) &&
         DmFindResource(libraryDbP, PALM_TLS_SEGMENT_TYPE,
            firstSegmentId, 0) == dmMaxRecordIndex)) {
        firstSegmentId = PALM_TLS_BROWSER_SEGMENT_FIRST_ID;
        relocId = PALM_TLS_BROWSER_RELOC_ID;
        segmentCount = PALM_TLS_SEGMENT_COUNT;
    }

    RemoveOrphanedWorkDatabase();

    if (profile) {
        now = TimGetTicks();
        engineP->loadProfile.ticks[palmTlsLoadSetup] = now - cursor;
        engineP->loadProfile.calls[palmTlsLoadSetup] = 1; cursor = now;
    }
    for (index = 0; index < segmentCount; index++) {
        resourceHandles[index] = GetLibraryResource(libraryDbP,
            PALM_TLS_SEGMENT_TYPE,
            (DmResID)(firstSegmentId + index));
        if (resourceHandles[index] == 0) {
            resultP->status = palmTlsStatusResourceMissing;
            goto cleanup;
        }
        segmentSizes[index] = MemHandleSize(resourceHandles[index]);
    }
    UInt16 armIndex = DmFindResource(libraryDbP, 'armc', 1, 0);
    Boolean features = armIndex != dmMaxRecordIndex &&
        AllocateCodeFeatures(engineP, segmentSizes, segmentCount);
    if (!features && !OpenWorkDatabase(engineP, resultP)) goto cleanup;
    for (index = 0; index < segmentCount; index++) {
        if (engineP->segments[index]) continue;
        engineP->segmentHandles[index] = index != PALM_TLS_WRITABLE_SEGMENT
            ? DmNewResource(engineP->workDbP, PALM_TLS_WORK_TYPE, index,
                segmentSizes[index])
            : MemHandleNew(segmentSizes[index]);
        if (engineP->segmentHandles[index] == 0) {
            resultP->status = palmTlsStatusNoMemory;
            resultP->platformError = DmGetLastErr();
            goto cleanup;
        }
        if (index == PALM_TLS_WRITABLE_SEGMENT) {
            Err error = MemHandleSetOwner(engineP->segmentHandles[index], 0);
            if (error != errNone) {
                resultP->status = palmTlsStatusNoMemory;
                resultP->platformError = error;
                goto cleanup;
            }
        }
        engineP->segments[index] = (UInt8 *)MemHandleLock(
            engineP->segmentHandles[index]);
        if (engineP->segments[index] == 0) {
            resultP->status = palmTlsStatusNoMemory;
            goto cleanup;
        }
    }

    if (profile) {
        now = TimGetTicks();
        engineP->loadProfile.ticks[palmTlsLoadCopy] = now - cursor;
        engineP->loadProfile.calls[palmTlsLoadCopy] = 1; cursor = now;
    }
    relocH = GetLibraryResource(libraryDbP, PALM_TLS_RELOC_TYPE,
        relocId);
    if (relocH == 0) {
        resultP->status = palmTlsStatusResourceMissing;
        goto cleanup;
    }
    relocationsP = (const UInt8 *)MemHandleLock(relocH);
    UInt32 relocSize = relocationsP ? MemHandleSize(relocH) : 0;
#ifdef PALM_TLS_ARM_RESIDENT
    UInt32 processor;
    MemHandle armH = NULL;
    if (relocationsP && relocSize >= 4 &&
        *(const UInt16 *)relocationsP == PALM_TLS_RELOC_VERSION &&
        armIndex != dmMaxRecordIndex && stateP->armStatus != palmTlsArmSelfTestFailed &&
        FtrGet(sysFtrCreator, sysFtrNumProcessorID, &processor) == errNone &&
        PalmTlsArmletSupportsProcessor(processor)) {
        armH = DmGetResourceIndex(libraryDbP, armIndex);
        if (armH) entryP = (NativeFuncType *)MemHandleLock(armH);
    }
    NativeFuncType *lockedP = entryP;
    if (entryP && !CheckRelocator(entryP)) entryP = NULL;
#endif
    Boolean relocated = relocationsP && ApplyRelocations(relocationsP,
        relocSize, engineP->segments, segmentSizes, resourceHandles, resultP, entryP);
#ifdef PALM_TLS_ARM_RESIDENT
    if (lockedP) MemHandleUnlock(armH);
    if (armH) DmReleaseResource(armH);
#endif
    if (!relocated) {
#ifdef PALM_TLS_ARM_RESIDENT
        /* Preserve specific errors set by the copy or allocation helpers. */
        if (resultP->status == palmTlsStatusBadParameter ||
            resultP->status == palmTlsStatusOk)
#else
        if (resultP->status == palmTlsStatusOk)
#endif
            resultP->status = palmTlsStatusRelocationFailed;
        goto cleanup;
    }

    if (profile) {
        now = TimGetTicks();
        engineP->loadProfile.ticks[palmTlsLoadRelocate] = now - cursor;
        engineP->loadProfile.calls[palmTlsLoadRelocate] = 1;
    }
    engineP->protocol = protocol;
    engineP->loaded = true;
    {
        PalmTlsEngineParams initParams;
        MemSet(&initParams, sizeof(initParams), 0);
        initParams.command = palmTlsEngineInitialize;
        initParams.libraryDbRefP = &libraryDbP;
        if (profile) initParams.options |= PALM_TLS_ENGINE_PROFILE_STARTUP;
        initParams.controlP = &engineP->controls[0];
        if (stateP->armStatus == palmTlsArmSelfTestFailed)
            initParams.options |= PALM_TLS_ENGINE_DISABLE_ARM;
        ((PalmTlsEntryProc)engineP->segments[0])(&initParams, resultP);
        if (resultP->status != palmTlsStatusOk) goto cleanup;
    }
    resultP->loadTicks = TimGetTicks() - loadStart;
    if (profile) {
        UInt32 accounted = 0;
        for (index = palmTlsLoadNative; index <= palmTlsLoadQualify; index++) {
            engineP->loadProfile.ticks[index] = resultP->loadProfile.ticks[index];
            engineP->loadProfile.calls[index] = resultP->loadProfile.calls[index];
        }
        for (index = 0; index < palmTlsLoadPhaseCount; index++)
            accounted += engineP->loadProfile.ticks[index];
        engineP->loadProfile.ticks[palmTlsLoadOther] = resultP->loadTicks - accounted;
        engineP->loadProfile.calls[palmTlsLoadOther] = 1;
        engineP->loadProfile.elapsedTicks = resultP->loadTicks;
        engineP->loadProfile.complete = true;
    }

cleanup:
    if (relocationsP != 0) MemHandleUnlock(relocH);
    if (relocH != 0) DmReleaseResource(relocH);
    for (index = 0; index < PALM_TLS_SEGMENT_COUNT; index++)
        if (resourceHandles[index] != 0)
            DmReleaseResource(resourceHandles[index]);
    if (libraryDbP != 0) DmCloseDatabase(libraryDbP);
    if (resultP->status != palmTlsStatusOk) {
        PalmTlsUnloadEngine(stateP);
        return false;
    }
    return true;
}

static Boolean EngineHasActiveSessions(const PalmTlsLoadedEngine *engineP)
{
    UInt16 index;
    for (index = 0; index < PALM_TLS_MAX_SESSIONS; index++)
        if (engineP->controls[index].active ||
            engineP->controls[index].opening)
            return true;
    return false;
}

static PalmTlsEngineControl *FindSessionControl(
    PalmTlsLoadedEngine *engineP, UInt32 sessionId)
{
    UInt16 index;
    for (index = 0; index < PALM_TLS_MAX_SESSIONS; index++)
        if ((engineP->controls[index].active ||
             engineP->controls[index].opening) &&
            engineP->controls[index].sessionId == sessionId)
            return &engineP->controls[index];
    return 0;
}

static PalmTlsEngineControl *AcquireSessionControl(
    PalmTlsLoadedEngine *engineP)
{
    UInt16 index;
    for (index = 0; index < PALM_TLS_MAX_SESSIONS; index++) {
        PalmTlsEngineControl *controlP = &engineP->controls[index];
        if (!controlP->active && !controlP->opening) {
            if (!controlP->initialized) {
                controlP->initialized = true;
                controlP->armStatus = engineP->controls[0].armStatus;
                controlP->armSelfTestError =
                    engineP->controls[0].armSelfTestError;
                controlP->armFallbackError =
                    engineP->controls[0].armFallbackError;
            }
            return controlP;
        }
    }
    return 0;
}

UInt16 PalmTlsExecute(PalmTlsLibraryState *stateP,
                      const PalmTlsEngineParams *paramsP,
                      PalmTlsEngineResult *resultP)
{
    PalmTlsEngineParams params;
    PalmTlsEngineControl *controlP;
    UInt32 loadTicks = 0;
    Boolean loadedHere = false;
#ifdef PALM_TLS_ARM_RESIDENT
    ClearResult(resultP, sizeof(*resultP));
#else
    ClearEngineResult(resultP);
#endif
    resultP->status = palmTlsStatusBadParameter;
    if (stateP == 0 || paramsP == 0) return resultP->status;
    /* Include cold loading, trust setup and key generation in the open
     * budget. The slot is only known after loading the protocol engine. */
    Boolean budget = (paramsP->command == palmTlsEngineSessionOpen ||
                      paramsP->command == palmTlsEngineSessionHandshake) &&
                     (paramsP->options & PALM_TLS_SESSION_COOPERATIVE);
    UInt32 start = budget ? TimGetTicks() : 0;
    if (stateP->engine.loaded &&
        stateP->engine.protocol != paramsP->protocol) {
        if (EngineHasActiveSessions(&stateP->engine)) {
            resultP->status = palmTlsStatusBusy;
            return resultP->status;
        }
        PalmTlsUnloadEngine(stateP);
    }
    if (!stateP->engine.loaded) {
        if (!LoadEngine(stateP, paramsP->protocol, paramsP->options, resultP))
            return resultP->status;
        loadTicks = resultP->loadTicks;
        loadedHere = true;
    }
#ifdef PALM_TLS_ARM_RESIDENT
    CopyParams(&params, paramsP, sizeof(params));
#else
    CopyEngineParams(&params, paramsP);
#endif
    switch (params.command) {
        case palmTlsEngineExchange:
        case palmTlsEngineSessionOpen:
            controlP = AcquireSessionControl(&stateP->engine);
            if (controlP == 0) {
                resultP->status = palmTlsStatusBusy;
                return resultP->status;
            }
            params.controlP = controlP;
            MemSet(&controlP->loadProfile, sizeof(controlP->loadProfile), 0);
            if (loadedHere) MemMove(&controlP->loadProfile, &stateP->engine.loadProfile,
                                   sizeof(controlP->loadProfile));
            break;
        case palmTlsEngineGetProfile: {
            UInt16 slot;
            params.controlP = 0;
            for (slot = 0; slot < PALM_TLS_MAX_SESSIONS; slot++) {
                PalmTlsEngineControl *candidate = &stateP->engine.controls[slot];
                if (candidate->profiler.enabled &&
                    candidate->profiler.result.sessionId == params.sessionId)
                    params.controlP = candidate;
            }
            if (!params.controlP) return resultP->status;
            break;
        }
        case palmTlsEngineSessionWrite:
        case palmTlsEngineSessionRead:
        case palmTlsEngineSessionClose:
        case palmTlsEngineSessionHandshake:
        case palmTlsEngineSessionCancel:
            controlP = FindSessionControl(&stateP->engine,
                                          params.sessionId);
            if (controlP == 0) return resultP->status;
            params.controlP = controlP;
            break;
        case palmTlsEngineSelfTest:
        case palmTlsEngineGenerateIdentity:
        case palmTlsEngineSeedFromStylus:
        case palmTlsEngineRotateSeed:
            if (EngineHasActiveSessions(&stateP->engine)) {
                resultP->status = palmTlsStatusBusy;
                return resultP->status;
            }
            params.controlP = &stateP->engine.controls[0];
            break;
        default:
            break;
    }
    if (budget) {
        params.controlP->stepStartTicks = start;
        params.controlP->stepRead = false;
        params.controlP->stepWrote = false;
    }
    if (params.protocol == palmTlsProtocolModern) {
        Boolean stylus = params.command == palmTlsEngineSessionOpen ?
            (params.options & PALM_TLS_SESSION_REQUIRE_STYLUS_RANDOM) != 0 :
            (params.controlP && params.controlP->browserStylusRandom);
        params.drbgP = stylus ? &stateP->browserStylusDrbg : &stateP->hostDrbg;
    } else params.drbgP = &stateP->drbg;
    ((PalmTlsEntryProc)stateP->engine.segments[0])(&params, resultP);
    resultP->loadTicks = loadTicks;
    return resultP->status;
}
