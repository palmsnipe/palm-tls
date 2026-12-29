#include <PalmOS.h>
#include <PceNativeCall.h>
#include <stddef.h>
#include <time.h>
#include <wolfssl/wolfcrypt/tfm.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include "palm_tls.h"
#include "tls_armlet.h"
#include "tls_arm_compat.h"
#include "tls_verify_profile.h"
#include "tls_palm.h"
#include "../arm/armlet_abi.h"

#define PALM_TLS_ARMLET_TYPE 'armc'
#define PALM_TLS_ARMLET_ID 1
typedef struct PalmTlsArmletMultiplyRequest {
    UInt8 version;
    UInt8 leftUsed;
    UInt8 rightUsed;
    UInt8 command;
    UInt8 left[PALM_TLS_ARMLET_DIGIT_BYTES];
    UInt8 right[PALM_TLS_ARMLET_DIGIT_BYTES];
    UInt8 output[PALM_TLS_ARMLET_DIGIT_BYTES];
} PalmTlsArmletMultiplyRequest;

typedef char PalmTlsArmletDigitSizeAssert[sizeof(fp_digit) == 2 ? 1 : -1];
_Static_assert(FP_SIZE >= PALM_TLS_ARMLET_MAX_DIGITS,
    "wolfSSL digit capacity must cover the ARMlet request");
#ifdef PALM_WOLFSSL_RSA4096
_Static_assert(FP_SIZE >= 2 * PALM_TLS_ARMLET_RSA_MAX_DIGITS,
    "wolfSSL must be able to verify the same RSA keys in software");
#endif

static DmOpenRef gArmletDatabaseP;
static MemHandle gArmletHandle;
static NativeFuncType *gArmletEntryP;
static PalmTlsArmletMultiplyRequest *gRequestP;
static ecc_point *gRawP256PointP;
static Boolean gArmletChecked;
static Boolean gArmletEnabled;
#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
static Boolean gHmacSha256Enabled;
static Boolean gHmacSha384Enabled;
static Boolean gAesGcmPrepareEnabled;
#endif
#ifdef WOLFSSL_SHA384
static Boolean gSha512Enabled;
#endif
#if defined(PALM_WOLFSSL_RSA4096) && defined(WOLFSSL_RSA_VERIFY_ONLY)
static UInt8 gRsa65537Status;
#endif
/* ChaCha20-Poly1305 is only offered when its own known answer passes. */
static Boolean gChaChaPolyEnabled;
static Boolean gEd25519FieldEnabled;
static UInt16 gArmletStatus = palmTlsArmUnavailable;

typedef struct PalmTlsArmletAesKey {
    Aes *aesP;
    UInt8 *cacheAllocation;
    UInt8 key[32], length;
    Boolean firstRecord;
} PalmTlsArmletAesKey;

#define PALM_TLS_ARMLET_AES_KEY_SLOTS \
    (PALM_TLS_MAX_CONCURRENT_SESSIONS * 2)

static PalmTlsArmletAesKey gAesKeys[PALM_TLS_ARMLET_AES_KEY_SLOTS];

static void SetRequestDigit(UInt8 *bytesP, UInt16 index, UInt16 value)
{
    bytesP[index * 2] = (UInt8)(value >> 8);
    bytesP[index * 2 + 1] = (UInt8)value;
}

static UInt16 GetRequestDigit(const UInt8 *bytesP, UInt16 index)
{
    return (UInt16)(((UInt16)bytesP[index * 2] << 8) |
        bytesP[index * 2 + 1]);
}

static Boolean RunMultiplyKnownAnswer(void)
{
    static const UInt16 right[16] = {
        0xc296, 0xd898, 0x3945, 0xf4a1, 0x33a0, 0x2deb, 0x7d81, 0x7703,
        0x40f2, 0x63a4, 0xe6e5, 0xf8bc, 0x4247, 0xe12c, 0xd1f2, 0x6b17
    };
    static const UInt16 expected[32] = {
        0x3d6a, 0x2767, 0xc6ba, 0x0b5e, 0xcc5f, 0xd214, 0x827e, 0x88fc,
        0xbf0d, 0x9c5b, 0x191a, 0x0743, 0xbdb8, 0x1ed3, 0x2e0d, 0x94e8,
        0xc295, 0xd898, 0x3945, 0xf4a1, 0x33a0, 0x2deb, 0x7d81, 0x7703,
        0x40f2, 0x63a4, 0xe6e5, 0xf8bc, 0x4247, 0xe12c, 0xd1f2, 0x6b17
    };
    UInt16 index;
    UInt32 used;
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = 16;
    requestP->rightUsed = 16;
    requestP->command = PALM_TLS_ARMLET_COMMAND_MULTIPLY;
    for (index = 0; index < 16; index++) {
        SetRequestDigit(requestP->left, index, 0xffff);
        SetRequestDigit(requestP->right, index, right[index]);
    }
    MemSet(requestP->output, sizeof(requestP->output), 0xa5);
    used = PceNativeCall(gArmletEntryP, requestP);
    if (used != 32) return false;
    for (index = 0; index < 32; index++)
        if (GetRequestDigit(requestP->output, index) != expected[index])
            return false;
    return true;
}

static const UInt8 kP256Generator[64] = {
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
    0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
    0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
    0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
    0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5
};

static Boolean RunP256KnownAnswer(void)
{
    /* Largest 320-bit value congruent to 1 mod n. Exercise both high
     * carries and ordinary subtraction before checking the result (1, G). */
    static const UInt8 sample[40] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff, 0xfe,
        0xbc, 0xe6, 0xfa, 0xad, 0x63, 0xfe, 0x99, 0x32,
        0xdd, 0xea, 0x6e, 0x9a, 0x49, 0x05, 0x51, 0x8f,
        0x08, 0xa9, 0x5a, 0x8e, 0x03, 0x9c, 0xda, 0xb0
    };
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt16 index;
    MemSet(requestP, sizeof(*requestP), 0);
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_KEYGEN;
    MemMove(requestP->left, sample, sizeof(sample));
    if (PceNativeCall(gArmletEntryP, requestP) !=
        PALM_TLS_ARMLET_P256_SUCCESS) return false;
    for (index = 0; index < 31; index++)
        if (requestP->output[index] != 0) return false;
    if (requestP->output[31] != 1) return false;
    for (index = 0; index < sizeof(kP256Generator); index++)
        if (requestP->output[32 + index] != kP256Generator[index]) return false;
    MemSet(requestP->left, sizeof(sample), 0);
    requestP->left[31] = 1;
    MemMove(requestP->right, kP256Generator, sizeof(kP256Generator));
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_MUL;
    if (PceNativeCall(gArmletEntryP, requestP) !=
        PALM_TLS_ARMLET_P256_SUCCESS) return false;
    MemMove(requestP->right, requestP->output, 96);
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_MAP;
    if (PceNativeCall(gArmletEntryP, requestP) !=
        PALM_TLS_ARMLET_P256_SUCCESS) return false;
    for (index = 0; index < sizeof(kP256Generator); index++)
        if (requestP->output[index] != kP256Generator[index]) return false;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_VALIDATE;
    MemMove(requestP->right, kP256Generator, sizeof(kP256Generator));
    MemSet(requestP->output, sizeof(requestP->output), 0xa5);
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_P256_SUCCESS)
        return false;
    requestP->right[63] ^= 1;
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_P256_INVALID_POINT)
        return false;
    MemSet(requestP->right, 32, 0xff);
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_P256_OUT_OF_RANGE)
        return false;
    for (index = 0; index < sizeof(requestP->output); index++)
        if (requestP->output[index] != 0xa5) return false;
    return true;
}

static void InitSha256Request(PalmTlsArmletMultiplyRequest *requestP, UInt8 blocks)
{
    static const UInt8 initial[32] = {
        0x6a,0x09,0xe6,0x67,0xbb,0x67,0xae,0x85,
        0x3c,0x6e,0xf3,0x72,0xa5,0x4f,0xf5,0x3a,
        0x51,0x0e,0x52,0x7f,0x9b,0x05,0x68,0x8c,
        0x1f,0x83,0xd9,0xab,0x5b,0xe0,0xcd,0x19
    };
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_SHA256_TRANSFORM;
    requestP->rightUsed = blocks;
    MemMove(requestP->left, initial, sizeof(initial));
}

static Boolean RunSha256KnownAnswer(void)
{
    static const UInt8 expected[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
        0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
        0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt16 index;
    MemSet(requestP, sizeof(*requestP), 0);
    InitSha256Request(requestP, 1);
    requestP->right[0] = 'a';
    requestP->right[1] = 'b';
    requestP->right[2] = 'c';
    requestP->right[3] = 0x80;
    requestP->right[63] = 24;
    if (PceNativeCall(gArmletEntryP, requestP) !=
        PALM_TLS_ARMLET_SUCCESS) return false;
    for (index = 0; index < sizeof(expected); index++)
        if (requestP->output[index] != expected[index]) return false;
    return true;
}

#ifdef WOLFSSL_SHA384
#ifdef PALM_WOLFSSL_BROWSER
#define PALM_TLS_SHA512_BRIDGE __attribute__((section(".sha512_armlet"), noinline))
#else
#define PALM_TLS_SHA512_BRIDGE
#endif

PALM_TLS_SHA512_BRIDGE
static Boolean RunSha384KnownAnswer(void)
{
    static const UInt8 initial[64] = {
        0xcb,0xbb,0x9d,0x5d,0xc1,0x05,0x9e,0xd8,
        0x62,0x9a,0x29,0x2a,0x36,0x7c,0xd5,0x07,
        0x91,0x59,0x01,0x5a,0x30,0x70,0xdd,0x17,
        0x15,0x2f,0xec,0xd8,0xf7,0x0e,0x59,0x39,
        0x67,0x33,0x26,0x67,0xff,0xc0,0x0b,0x31,
        0x8e,0xb4,0x4a,0x87,0x68,0x58,0x15,0x11,
        0xdb,0x0c,0x2e,0x0d,0x64,0xf9,0x8f,0xa7,
        0x47,0xb5,0x48,0x1d,0xbe,0xfa,0x4f,0xa4
    };
    static const UInt8 expected[48] = {
        0xcb,0x00,0x75,0x3f,0x45,0xa3,0x5e,0x8b,
        0xb5,0xa0,0x3d,0x69,0x9a,0xc6,0x50,0x07,
        0x27,0x2c,0x32,0xab,0x0e,0xde,0xd1,0x63,
        0x1a,0x8b,0x60,0x5a,0x43,0xff,0x5b,0xed,
        0x80,0x86,0x07,0x2b,0xa1,0xe7,0xcc,0x23,
        0x58,0xba,0xec,0xa1,0x34,0xc8,0x25,0xa7
    };
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    MemSet(requestP, sizeof(*requestP), 0);
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_SHA512_TRANSFORM;
    requestP->rightUsed = 1;
    MemMove(requestP->left, initial, sizeof(initial));
    requestP->right[0] = 'a';
    requestP->right[1] = 'b';
    requestP->right[2] = 'c';
    requestP->right[3] = 0x80;
    requestP->right[127] = 24;
    return PceNativeCall(gArmletEntryP, requestP) == PALM_TLS_ARMLET_SUCCESS &&
        MemCmp(requestP->output, expected, sizeof(expected)) == 0;
}
#endif

#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
/* RFC 4231 test case 1 uses the same key and message for both digests. */
static Boolean RunHmacKnownAnswer(UInt8 command)
{
    static const UInt8 sha256[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,
        0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,
        0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };
    static const UInt8 sha384[48] = {
        0xaf,0xd0,0x39,0x44,0xd8,0x48,0x95,0x62,
        0x6b,0x08,0x25,0xf4,0xab,0x46,0x90,0x7f,
        0x15,0xf9,0xda,0xdb,0xe4,0x10,0x1e,0xc6,
        0x82,0xaa,0x03,0x4c,0x7c,0xeb,0xc5,0x9c,
        0xfa,0xea,0x9e,0xa9,0x07,0x6e,0xde,0x7f,
        0x4a,0xf1,0x52,0xe8,0xb2,0xfa,0x9c,0xb6
    };
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = command;
    requestP->leftUsed = 20;
    requestP->rightUsed = 8;
    MemSet(requestP->left, 20, 0x0b);
    MemMove(requestP->right, "Hi There", 8);
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_SUCCESS)
        return false;
    if (command == PALM_TLS_ARMLET_COMMAND_HMAC_SHA384)
        return MemCmp(requestP->output, sha384, sizeof(sha384)) == 0;
    return MemCmp(requestP->output, sha256, sizeof(sha256)) == 0;
}
#endif

static void PutRequest32(UInt8 *bytesP, UInt32 value)
{
#if defined(__m68k__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    /* All descriptor words and padded bit counts sit at even offsets in
     * the Palm heap request. The pointer value being encoded may be odd.
     * Copy the representation without aliasing UInt8 storage as UInt32. */
    __builtin_memcpy(__builtin_assume_aligned(bytesP, 2), &value, 4);
#else
    bytesP[0] = (UInt8)(value >> 24);
    bytesP[1] = (UInt8)(value >> 16);
    bytesP[2] = (UInt8)(value >> 8);
    bytesP[3] = (UInt8)value;
#endif
}

/* One optional nonmoving allocation per active AES object. Keep the original
 * address for release and round the native context up inside the allocation. */
#define AES_CACHE_ALLOCATION (PALM_TLS_ARMLET_GCM_CACHE_BYTES + 3)

static void ClearAesKey(PalmTlsArmletAesKey *slot)
{
    if (slot->cacheAllocation) {
        MemSet(slot->cacheAllocation, AES_CACHE_ALLOCATION, 0);
        WolfPalmFree(slot->cacheAllocation);
    }
    MemSet(slot, sizeof(*slot), 0);
}

static void ClearAesKeys(void)
{
    for (UInt16 i = 0; i < PALM_TLS_ARMLET_AES_KEY_SLOTS; i++)
        if (gAesKeys[i].aesP) ClearAesKey(&gAesKeys[i]);
}

static UInt32 CallAesGcmRecord(PalmTlsArmletAesKey *slot, const UInt8 *nonce,
                               const UInt8 *input, UInt8 *output, UInt32 length,
                               const UInt8 *aad, UInt32 aadLength, UInt8 *tag,
                               UInt8 tagLength, Boolean decrypt)
{
    PalmTlsArmletMultiplyRequest *request = gRequestP;
    UInt8 *fields = request->left;
    request->version = PALM_TLS_ARMLET_VERSION;
    request->leftUsed = slot->length;
    request->rightUsed = tagLength;
    fields[PALM_TLS_ARMLET_GCM_RECORD_DECRYPT] = decrypt;
    if (slot->firstRecord)
        slot->cacheAllocation = WolfPalmMalloc(AES_CACHE_ALLOCATION);
    if (slot->cacheAllocation) {
        request->command = PALM_TLS_ARMLET_COMMAND_AES_GCM_CACHED_RECORD;
        fields[PALM_TLS_ARMLET_GCM_CACHE_INIT] = slot->firstRecord;
        PutRequest32(fields + PALM_TLS_ARMLET_GCM_CACHE_ADDRESS,
                     ((UInt32)slot->cacheAllocation + 3UL) & ~3UL);
    } else {
        request->command = PALM_TLS_ARMLET_COMMAND_AES_GCM_RECORD;
    }
    if (slot->firstRecord || !slot->cacheAllocation)
        MemMove(fields + PALM_TLS_ARMLET_GCM_RECORD_KEY, slot->key, slot->length);
    MemMove(fields + PALM_TLS_ARMLET_GCM_RECORD_NONCE, nonce, 12);
    PutRequest32(fields + PALM_TLS_ARMLET_GCM_RECORD_INPUT, (UInt32)input);
    PutRequest32(fields + PALM_TLS_ARMLET_GCM_RECORD_OUTPUT, (UInt32)output);
    PutRequest32(fields + PALM_TLS_ARMLET_GCM_RECORD_LENGTH, length);
    PutRequest32(fields + PALM_TLS_ARMLET_GCM_RECORD_AAD, (UInt32)aad);
    PutRequest32(fields + PALM_TLS_ARMLET_GCM_RECORD_AAD_LENGTH, aadLength);
    if (decrypt) MemMove(fields + PALM_TLS_ARMLET_GCM_RECORD_TAG, tag, tagLength);
    UInt32 status = PceNativeCall(gArmletEntryP, request);
    if (status == PALM_TLS_ARMLET_SUCCESS && !decrypt)
        MemMove(tag, fields + PALM_TLS_ARMLET_GCM_RECORD_TAG, tagLength);
    if (status == PALM_TLS_ARMLET_SUCCESS || (decrypt && status == PALM_TLS_ARMLET_AUTH_FAILED)) {
        if (slot->firstRecord && slot->cacheAllocation) MemSet(slot->key, sizeof(slot->key), 0);
        slot->firstRecord = false;
    } else {
        /* The native call may have failed before consuming the raw key. */
        MemSet(fields + PALM_TLS_ARMLET_GCM_RECORD_KEY, 32, 0);
        ClearAesKey(slot);
    }
    return status;
}

#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
static Boolean CallAesGcmPrepare(const UInt8 *keyP, UInt8 length)
{
    gRequestP->version = PALM_TLS_ARMLET_VERSION;
    gRequestP->leftUsed = length;
    gRequestP->rightUsed = 0;
    gRequestP->command = PALM_TLS_ARMLET_COMMAND_AES_GCM_PREPARE;
    MemMove(gRequestP->left, keyP, length);
    return PceNativeCall(gArmletEntryP, gRequestP) == PALM_TLS_ARMLET_SUCCESS;
}

/* Check the exported final round key and H independently of the record
 * tests. Failure leaves the existing first-record setup available. */
static Boolean RunAesGcmPrepareKnownAnswer(Boolean wide)
{
    static const UInt8 zero[32] = {0};
    static const UInt8 last[2][16] = {
        {0xb4,0xef,0x5b,0xcb,0x3e,0x92,0xe2,0x11,0x23,0xe9,0x51,0xcf,0x6f,0x8f,0x18,0x8e},
        {0x10,0xf8,0x0a,0x17,0x53,0xbf,0x72,0x9c,0x45,0xc9,0x79,0xe7,0xcb,0x70,0x63,0x85}
    };
    static const UInt8 hash[2][16] = {
        {0x66,0xe9,0x4b,0xd4,0xef,0x8a,0x2c,0x3b,0x88,0x4c,0xfa,0x59,0xca,0x34,0x2b,0x2e},
        {0xdc,0x95,0xc0,0x78,0xa2,0x40,0x89,0x89,0xad,0x48,0xa2,0x14,0x92,0x84,0x20,0x87}
    };
    Boolean ok = CallAesGcmPrepare(zero, wide ? 32 : 16) &&
        !MemCmp(gRequestP->output + (wide ? 224 : 160), last[wide], 16) &&
        !MemCmp(gRequestP->output + PALM_TLS_ARMLET_GCM_SCHEDULE_BYTES, hash[wide], 16);
    MemSet(gRequestP, sizeof(*gRequestP), 0);
    return ok;
}
#endif

#ifdef PALM_WOLFSSL_BROWSER
__attribute__((section(".aes_gcm_self_test")))
#endif
static Boolean RunAesGcmKnownAnswer(Boolean wide)
{
    static const UInt8 cipher[2][16] = {
        {0x03,0x88,0xda,0xce,0x60,0xb6,0xa3,0x92,0xf3,0x28,0xc2,0xb9,0x71,0xb2,0xfe,0x78},
        {0xce,0xa7,0x40,0x3d,0x4d,0x60,0x6b,0x6e,0x07,0x4e,0xc5,0xd3,0xba,0xf3,0x9d,0x18}
    };
    static const UInt8 tag[2][16] = {
        {0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xdf},
        {0xd0,0xd1,0xc8,0xa7,0x99,0x99,0x6b,0xf0,0x26,0x5b,0x98,0xb5,0xd4,0x8a,0xb9,0x19}
    };
    static const UInt8 zero[32] = {0};
    UInt8 data[16], recordTag[16];
    PalmTlsArmletAesKey slot = {0};
    slot.length = wide ? 32 : 16;
    slot.firstRecord = true;
    Boolean ok = CallAesGcmRecord(&slot, zero, zero, data, sizeof(data), 0, 0,
        recordTag, sizeof(recordTag), false) == PALM_TLS_ARMLET_SUCCESS &&
        !MemCmp(data, cipher[wide], sizeof(data)) && !MemCmp(recordTag, tag[wide], sizeof(recordTag));
    if (ok) {
        ok = CallAesGcmRecord(&slot, zero, data, data, sizeof(data), 0, 0,
            recordTag, sizeof(recordTag), true) == PALM_TLS_ARMLET_SUCCESS &&
            !MemCmp(data, zero, sizeof(data));
    }
    if (ok) {
        recordTag[0] ^= 1;
        MemMove(data, cipher[wide], sizeof(data));
        ok = CallAesGcmRecord(&slot, zero, data, data, sizeof(data), 0, 0,
            recordTag, sizeof(recordTag), true) == PALM_TLS_ARMLET_AUTH_FAILED &&
            !MemCmp(data, cipher[wide], sizeof(data));
    }
    ClearAesKey(&slot);
    return ok;
}

static Boolean RunOrderKnownAnswer(void)
{
    static const UInt8 r[32] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50
    };
    static const UInt8 expected[96] = {
        0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff,
        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x21, 0x8c, 0x82, 0xa9, 0x2c, 0x74, 0x30, 0xbd,
        0x86, 0x23, 0x1a, 0x9e, 0x81, 0xce, 0x6d, 0x57,
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42,
        0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42,
        0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa9
    };
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    /* Maximum 256-bit digest, r=n-1, s=2 exercises digest reduction,
     * the 257-bit halving carry, and both modular products. */
    MemSet(requestP, sizeof(*requestP), 0);
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_ORDER;
    MemSet(requestP->left, 32, 0xff);
    MemMove(requestP->left + 32, r, sizeof(r));
    requestP->left[95] = 2;
    return PceNativeCall(gArmletEntryP, requestP) == PALM_TLS_ARMLET_SUCCESS &&
        MemCmp(requestP->output, expected, sizeof(expected)) == 0;
}

#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
/* The native reader consumes the first nine 16-bit calendar fields. */
_Static_assert(sizeof(int) == 2 && offsetof(struct tm, tm_sec) == 0 &&
    offsetof(struct tm, tm_min) == 2 && offsetof(struct tm, tm_hour) == 4 &&
    offsetof(struct tm, tm_mday) == 6 && offsetof(struct tm, tm_mon) == 8 &&
    offsetof(struct tm, tm_year) == 10 && offsetof(struct tm, tm_wday) == 12 &&
    offsetof(struct tm, tm_yday) == 14 && offsetof(struct tm, tm_isdst) == 16,
    "unexpected Palm UTC calendar layout");

/* Borrow the existing request until the caller finishes filling ASNGetData.
 * Only the synchronous template decoder consumes this result. */
const UInt32 *PalmTlsArmletCertItems(const UInt8 *input, UInt32 length,
                                    UInt32 start, const UInt8 *items, int *datesValid)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    _Static_assert(PALM_TLS_ARMLET_TRUST_DATE_OFFSET + sizeof(UInt32) <=
        sizeof(requestP->output), "certificate item table must fit");
    if (!gArmletEnabled || !requestP || !input || start >= length) return 0;
    const struct tm *clock = datesValid ? WolfPalmTrustDate() : NULL;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = clock ? PALM_TLS_ARMLET_COMMAND_TRUST_ITEMS :
                               PALM_TLS_ARMLET_COMMAND_CERT_ITEMS;
    PutRequest32(requestP->left, (UInt32)input);
    PutRequest32(requestP->left + 4, length);
    PutRequest32(requestP->left + 8, start);
    PutRequest32(requestP->left + 12, (UInt32)items);
    if (clock)
        MemMove(requestP->left + 16, clock, PALM_TLS_ARMLET_CLOCK_BYTES);
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_SUCCESS)
        return 0;
    if (clock)
        *datesValid = ((const UInt32 *)requestP->output)[PALM_TLS_ARMLET_CERT_ITEMS * 3] == 1;
    return (const UInt32 *)requestP->output;
}

int PalmTlsArmletAnchorDates(const void *dates)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (!gArmletEnabled || !requestP || !dates) return 0;
    const struct tm *clock = WolfPalmTrustDate();
    if (!clock) return 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_ANCHOR_DATES;
    PutRequest32(requestP->left, (UInt32)dates);
    MemMove(requestP->left + 4, clock, PALM_TLS_ARMLET_CLOCK_BYTES);
    return PceNativeCall(gArmletEntryP, requestP) == PALM_TLS_ARMLET_SUCCESS;
}

/* Copy the complete table before value decoding can reuse the request
 * for a subject or authority key identifier hash. Zero selects wolfSSL. */
int PalmTlsArmletExtensions(const UInt8 *input, UInt32 length, void *entries,
                            UInt32 capacity)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt32 count;
    _Static_assert(4 + PALM_TLS_ARMLET_MAX_EXTENSIONS *
        PALM_TLS_ARMLET_EXTENSION_BYTES <= sizeof(requestP->output),
        "extension table must fit the request");
    if (!gArmletEnabled || !requestP || !input || !entries) return 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_EXTENSIONS;
    PutRequest32(requestP->left, (UInt32)input);
    PutRequest32(requestP->left + 4, length);
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_SUCCESS)
        return 0;
    MemMove(&count, requestP->output, sizeof(count));
    if (!count || count > PALM_TLS_ARMLET_MAX_EXTENSIONS ||
        count * PALM_TLS_ARMLET_EXTENSION_BYTES > capacity) return 0;
    MemMove(entries, requestP->output + 4, count * PALM_TLS_ARMLET_EXTENSION_BYTES);
    return (int)count;
}

/* As with CertItems, borrow the table only until the next native call.
 * A failed scan leaves both the digest and name decoding to wolfSSL. */
const void *PalmTlsArmletCertName(const UInt8 *input, UInt32 length, UInt8 *digest)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    _Static_assert(PALM_TLS_ARMLET_NAME_HEADER_BYTES +
        PALM_TLS_ARMLET_MAX_RDNS * PALM_TLS_ARMLET_RDN_BYTES <=
        sizeof(requestP->output), "name table must fit the request");
    if (!gArmletEnabled || !requestP || !input || !digest || length < 2 ||
        length > 32767) return 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_CERT_NAME;
    PutRequest32(requestP->left, (UInt32)input);
    PutRequest32(requestP->left + 4, length);
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_SUCCESS)
        return 0;
    MemMove(digest, requestP->output, 32);
    return requestP->output + 32;
}

/* Hash a public certificate name or key identifier in one request.
 * Leave room for the padding byte and the 64-bit big-endian bit count. */
int PalmTlsArmletCertHash(const UInt8 *input, UInt32 length, UInt8 *digest)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (!gArmletEnabled || !requestP || !digest || (!input && length) ||
        length > PALM_TLS_ARMLET_SHA256_MAX_BLOCKS * 64UL - 9UL)
        return -1;

    UInt32 padded = (length + 9UL + 63UL) & ~63UL;
    InitSha256Request(requestP, (UInt8)(padded / 64));
    if (length) MemMove(requestP->right, input, length);
    MemSet(requestP->right + length, padded - length, 0);
    requestP->right[length] = 0x80;
    PutRequest32(requestP->right + padded - 4, length * 8);
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_SUCCESS)
        return -1;
    MemMove(digest, requestP->output, 32);
    return 0;
}

#endif

#ifdef PALM_WOLFSSL_ARM_PEM
/* A zero skip leaves the entire bounded search to wolfSSL. */
UInt32 PalmTlsArmletPemPrefix(const UInt8 *input, UInt32 length)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (length < 64 || !gArmletEnabled) return 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_PEM_PREFIX;
    PutRequest32(requestP->left, (UInt32)input);
    PutRequest32(requestP->left + 4, length);
    UInt32 skip = PceNativeCall(gArmletEntryP, requestP);
    return skip <= length ? skip : 0;
}

UInt32 PalmTlsArmletBase64Prefix(const UInt8 *input, UInt32 length,
                                UInt8 *output, UInt32 capacity, UInt32 *written)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    *written = 0;
    if (length < 64 || !gArmletEnabled) return 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_BASE64_PREFIX;
    PutRequest32(requestP->left, (UInt32)input);
    PutRequest32(requestP->left + 4, length);
    PutRequest32(requestP->left + 8, (UInt32)output);
    PutRequest32(requestP->left + 12, capacity);
    UInt32 used = PceNativeCall(gArmletEntryP, requestP);
    if (used > length) return 0;
    UInt32 size;
    MemMove(&size, requestP->output, sizeof(size));
    if (size > capacity || size > used) return 0;
    *written = size;
    return used;
}
#endif

/* Fills the request for one record. state is wolfSSL's ChaCha X[16], whose
 * 32-bit words are already big-endian in 68K memory. */
static UInt32 CallChaChaPoly(const UInt32 *stateP, UInt8 *outputP,
                             const UInt8 *inputP, UInt32 length,
                             const UInt8 *aadP, UInt32 aadLength,
                             UInt8 *tagP, Boolean decrypt)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt8 *fieldsP = requestP->left;
    volatile UInt8 *stateBytesP = fieldsP + PALM_TLS_ARMLET_CHACHA_STATE_OFFSET;
    UInt32 status;
    UInt16 index;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_CHACHA_POLY;
    fieldsP[PALM_TLS_ARMLET_CHACHA_DECRYPT_OFFSET] = decrypt ? 1 : 0;
    MemMove(fieldsP + PALM_TLS_ARMLET_CHACHA_STATE_OFFSET, stateP, 64);
    PutRequest32(fieldsP + PALM_TLS_ARMLET_CHACHA_INPUT_OFFSET, (UInt32)inputP);
    PutRequest32(fieldsP + PALM_TLS_ARMLET_CHACHA_OUTPUT_OFFSET,
        (UInt32)outputP);
    PutRequest32(fieldsP + PALM_TLS_ARMLET_CHACHA_LENGTH_OFFSET, length);
    PutRequest32(fieldsP + PALM_TLS_ARMLET_CHACHA_AAD_OFFSET, (UInt32)aadP);
    PutRequest32(fieldsP + PALM_TLS_ARMLET_CHACHA_AAD_LENGTH_OFFSET, aadLength);
    if (decrypt) MemMove(fieldsP + PALM_TLS_ARMLET_CHACHA_TAG_OFFSET, tagP, 16);
    status = PceNativeCall(gArmletEntryP, requestP);
    if (status == PALM_TLS_ARMLET_SUCCESS && !decrypt)
        MemMove(tagP, fieldsP + PALM_TLS_ARMLET_CHACHA_TAG_OFFSET, 16);
    /* Also clear on native errors; volatile stores cannot be optimized away. */
    for (index = 0; index < 64; index++) stateBytesP[index] = 0;
    return status;
}

/* Seals and opens the start of RFC 8439's section 2.8.2 example, then
 * opens it with a wrong tag. */
static Boolean RunChaChaPolyKnownAnswer(void)
{
    static const UInt8 plain[] = "Ladies and Gentlemen of the class of '99";
    static const UInt8 aad[12] = {
        0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
    };
    static const UInt8 cipher[8] = {
        0xd3,0x1a,0x8d,0x34,0x64,0x8e,0x60,0xdb
    };
    static const UInt8 tag[16] = {
        0xf1,0x80,0xd4,0xe9,0x01,0x6c,0x65,0xa7,
        0xdd,0xe1,0x5e,0x31,0x06,0x07,0x5e,0xbd
    };
    UInt32 state[16];
    UInt8 data[sizeof(plain) - 1];
    UInt8 sealed[16];
    UInt16 index;
    state[0] = 0x61707865UL;
    state[1] = 0x3320646eUL;
    state[2] = 0x79622d32UL;
    state[3] = 0x6b206574UL;
    /* The key is 80 81 .. 9f, read as little-endian words. */
    for (index = 0; index < 8; index++)
        state[4 + index] = 0x80808080UL + 0x04040404UL * index + 0x03020100UL;
    state[12] = 0;
    state[13] = 0x00000007UL;
    state[14] = 0x43424140UL;
    state[15] = 0x47464544UL;
    MemMove(data, plain, sizeof(data));
    if (CallChaChaPoly(state, data, data, sizeof(data), aad, sizeof(aad),
            sealed, false) != PALM_TLS_ARMLET_SUCCESS) return false;
    for (index = 0; index < sizeof(cipher); index++)
        if (data[index] != cipher[index]) return false;
    for (index = 0; index < sizeof(tag); index++)
        if (sealed[index] != tag[index]) return false;
    sealed[0] ^= 1;
    if (CallChaChaPoly(state, data, data, sizeof(data), aad, sizeof(aad),
            sealed, true) != PALM_TLS_ARMLET_AUTH_FAILED) return false;
    sealed[0] ^= 1;
    if (CallChaChaPoly(state, data, data, sizeof(data), aad, sizeof(aad),
            sealed, true) != PALM_TLS_ARMLET_SUCCESS) return false;
    return MemCmp(data, plain, sizeof(data)) == 0;
}

static Boolean RunEd25519FieldKnownAnswer(void)
{
    /* (-3 + 2^26) * (7 - 2^26), expressed as centered ref10 limbs. */
    static const Int32 left[10] = { -3, 1 };
    static const Int32 right[10] = { 7, -1 };
    static const Int32 expected[10] = { -21, 10, -2 };
    Int32 actual[10];
    return PalmTlsArmletEd25519Field(actual, left, right,
        PALM_TLS_ARMLET_ED25519_MUL) &&
        MemCmp(actual, expected, sizeof(actual)) == 0;
}

/* Only the descriptor crosses PACE. The ARMlet reads the complete
 * input before updating the caller's big-endian state on success. */
#ifdef PALM_WOLFSSL_BROWSER
PALM_TLS_SHA512_BRIDGE
#endif
static Boolean CallShaBlocks(void *stateP, const UInt8 *inputP,
                             UInt8 stateBytes, UInt8 blocks)
{
    struct {
        UInt8 version, size, count, command;
        void *state;
        const UInt8 *input;
    } request;
    _Static_assert(sizeof(request) == 12, "native SHA block descriptor");
    request.version = PALM_TLS_ARMLET_VERSION;
    request.size = stateBytes;
    request.count = blocks;
    request.command = PALM_TLS_ARMLET_COMMAND_SHA_BLOCKS;
    request.state = stateP;
    request.input = inputP;
    return PceNativeCall(gArmletEntryP, &request) == PALM_TLS_ARMLET_SUCCESS;
}

/* Immediately repeat the abc vector with the live-state descriptor.
 * Compare all eight words, including the two truncated by SHA-384. */
#ifdef PALM_WOLFSSL_BROWSER
PALM_TLS_SHA512_BRIDGE
#endif
static Boolean RunShaBlocksKnownAnswer(UInt8 size)
{
    return CallShaBlocks(gRequestP->left, gRequestP->right, size, 1) &&
        MemCmp(gRequestP->left, gRequestP->output, size) == 0;
}

static Boolean IsArmProcessor(void)
{
    UInt32 processor = 0;
    return FtrGet(sysFtrCreator, sysFtrNumProcessorID, &processor) == errNone &&
        PalmTlsArmletSupportsProcessor(processor);
}

void PalmTlsArmletInitialize(DmOpenRef *libraryDbRefP)
{
    UInt16 resourceIndex;
    if (gArmletChecked) return;
    gArmletChecked = true;
    gArmletEnabled = false;
#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
    gHmacSha256Enabled = false;
    gHmacSha384Enabled = false;
    gAesGcmPrepareEnabled = false;
#endif
#ifdef WOLFSSL_SHA384
    gSha512Enabled = false;
#endif
    gChaChaPolyEnabled = false;
    gEd25519FieldEnabled = false;
    gRawP256PointP = 0;
    gArmletStatus = palmTlsArmUnavailable;
    if (!IsArmProcessor() || !libraryDbRefP || !*libraryDbRefP) return;
    resourceIndex = DmFindResource(*libraryDbRefP, PALM_TLS_ARMLET_TYPE,
        PALM_TLS_ARMLET_ID, 0);
    if (resourceIndex == dmMaxRecordIndex) return;
    gArmletHandle = DmGetResourceIndex(*libraryDbRefP, resourceIndex);
    if (gArmletHandle == 0) return;
    gArmletEntryP = (NativeFuncType *)MemHandleLock(gArmletHandle);
    if (gArmletEntryP != 0) {
        gRequestP = (PalmTlsArmletMultiplyRequest *)WolfPalmMalloc(
            sizeof(*gRequestP));
        if (gRequestP != 0) {
            gArmletEnabled = RunMultiplyKnownAnswer() &&
                RunP256KnownAnswer() && RunSha256KnownAnswer() &&
                RunShaBlocksKnownAnswer(32) &&
                RunAesGcmKnownAnswer(false) && RunAesGcmKnownAnswer(true) &&
                RunOrderKnownAnswer();
#ifdef WOLFSSL_SHA384
            gSha512Enabled = gArmletEnabled && RunSha384KnownAnswer() &&
                RunShaBlocksKnownAnswer(64);
#endif
#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
            gHmacSha256Enabled = gArmletEnabled &&
                RunHmacKnownAnswer(PALM_TLS_ARMLET_COMMAND_HMAC_SHA256);
            gHmacSha384Enabled = gSha512Enabled &&
                RunHmacKnownAnswer(PALM_TLS_ARMLET_COMMAND_HMAC_SHA384);
            gAesGcmPrepareEnabled = gArmletEnabled &&
                RunAesGcmPrepareKnownAnswer(false) && RunAesGcmPrepareKnownAnswer(true);
#endif
            gChaChaPolyEnabled = gArmletEnabled && RunChaChaPolyKnownAnswer();
            gEd25519FieldEnabled = gArmletEnabled;
            gEd25519FieldEnabled = gEd25519FieldEnabled && RunEd25519FieldKnownAnswer();
            gArmletStatus = gArmletEnabled ? palmTlsArmSelfTestPassed
                                           : palmTlsArmSelfTestFailed;
            gArmletDatabaseP = *libraryDbRefP;
            *libraryDbRefP = NULL;
            return;
        }
        gArmletEntryP = 0;
        MemHandleUnlock(gArmletHandle);
    }
    DmReleaseResource(gArmletHandle);
    gArmletHandle = 0;
}

void PalmTlsArmletShutdown(void)
{
    if (gRequestP != 0) MemPtrFree(gRequestP);
    if (gArmletEntryP != 0) MemHandleUnlock(gArmletHandle);
    if (gArmletHandle != 0) DmReleaseResource(gArmletHandle);
    if (gArmletDatabaseP != 0) DmCloseDatabase(gArmletDatabaseP);
    gArmletEntryP = 0;
    gRequestP = 0;
    gArmletHandle = 0;
    gArmletDatabaseP = 0;
    gArmletChecked = false;
    gArmletEnabled = false;
#if defined(PALM_WOLFSSL_RSA4096) && defined(WOLFSSL_RSA_VERIFY_ONLY)
    gRsa65537Status = 0;
#endif
#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
    gHmacSha256Enabled = false;
    gHmacSha384Enabled = false;
    gAesGcmPrepareEnabled = false;
#endif
#ifdef WOLFSSL_SHA384
    gSha512Enabled = false;
#endif
    gChaChaPolyEnabled = false;
    gEd25519FieldEnabled = false;
    gRawP256PointP = 0;
    gArmletStatus = palmTlsArmUnavailable;
    ClearAesKeys();
}

UInt16 PalmTlsArmletGetStatus(void)
{
    return gArmletStatus;
}

int PalmTlsArmletSha256Transform(word32 *digestP, const byte *blockP,
                                word32 blockCount)
{
    if (!gArmletEnabled || !digestP || !blockP ||
        blockCount == 0 || blockCount > PALM_TLS_ARMLET_SHA256_MAX_BLOCKS)
        return -1;
    return CallShaBlocks(digestP, blockP, 32, (UInt8)blockCount) ? 0 : -1;
}

#ifdef WOLFSSL_SHA384
PALM_TLS_SHA512_BRIDGE
int PalmTlsArmletSha512Transform(word64 *digestP, const byte *blockP,
                                word32 blockCount)
{
    if (!gSha512Enabled || !digestP || !blockP ||
        blockCount == 0 || blockCount > PALM_TLS_ARMLET_SHA512_MAX_BLOCKS)
        return -1;
    return CallShaBlocks(digestP, blockP, 64, (UInt8)blockCount) ? 0 : -1;
}
#endif

#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
/* Finish a copy of the live transcript directly in the native request.
 * The WolfCrypt state and partial block are already big-endian on Palm.
 * Leave larger byte counts to the full-width wolfSSL length handling. */
int PalmTlsArmletHashSnapshot(const void *stateP, const void *tailP,
    UInt32 buffered, UInt32 total, UInt16 digestSize, UInt8 *outputP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    Boolean sha384 = digestSize == 48;
    UInt16 block = sha384 ? 128 : 64;
    UInt16 stateSize = sha384 ? 64 : 32;
    if (!requestP || !stateP || !tailP || !outputP ||
        (sha384 ? !gSha512Enabled : (!gArmletEnabled || digestSize != 32)) ||
        total > 0x1fffffffUL || buffered != (total & (block - 1U)))
        return -1;

    UInt8 count = buffered < (sha384 ? 112U : 56U) ? 1 : 2;
    UInt16 padded = count * block;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = sha384 ? PALM_TLS_ARMLET_COMMAND_SHA512_TRANSFORM :
                                PALM_TLS_ARMLET_COMMAND_SHA256_TRANSFORM;
    requestP->rightUsed = count;
    MemMove(requestP->left, stateP, stateSize);
    if (buffered) MemMove(requestP->right, tailP, buffered);
    MemSet(requestP->right + buffered, padded - buffered, 0);
    requestP->right[buffered] = 0x80;
    PutRequest32(requestP->right + padded - 4, total * 8);
    UInt32 status = PceNativeCall(gArmletEntryP, requestP);
    if (status == PALM_TLS_ARMLET_SUCCESS)
        MemMove(outputP, requestP->output, digestSize);
    MemSet(requestP->left, stateSize, 0);
    MemSet(requestP->right, padded, 0);
    MemSet(requestP->output, stateSize, 0);
    return status == PALM_TLS_ARMLET_SUCCESS ? 0 : -1;
}

static int HkdfHmac(UInt8 command, UInt16 digestSize,
    const byte *keyP, word32 keyLength,
    const byte *messageP, word32 length, byte *outputP, word32 outputLength,
    int expand)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (!requestP || !outputP || !outputLength || outputLength > digestSize ||
        (!keyP && keyLength) || (!messageP && length))
        return -1;

    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = command;
    requestP->leftUsed = (UInt8)keyLength;
    if (keyLength) MemMove(requestP->left, keyP, keyLength);
    if (length && messageP != requestP->right)
        MemMove(requestP->right, messageP, length);
    if (expand) requestP->right[length++] = 1;
    requestP->rightUsed = (UInt8)length;
    UInt32 status = PceNativeCall(gArmletEntryP, requestP);
    if (status == PALM_TLS_ARMLET_SUCCESS)
        MemMove(outputP, requestP->output, outputLength);
    if (keyLength) MemSet(requestP->left, keyLength, 0);
    if (length) MemSet(requestP->right, length, 0);
    MemSet(requestP->output, digestSize, 0);
    return status == PALM_TLS_ARMLET_SUCCESS ? 0 : -1;
}

int PalmTlsArmletHkdfSha256(const byte *keyP, word32 keyLength,
    const byte *messageP, word32 length, byte *outputP, word32 outputLength,
    int expand)
{
    if (!gHmacSha256Enabled || keyLength > PALM_TLS_ARMLET_HMAC_KEY_MAX ||
        length > PALM_TLS_ARMLET_HMAC_MESSAGE_MAX - (expand != 0))
        return -1;
    return HkdfHmac(PALM_TLS_ARMLET_COMMAND_HMAC_SHA256, 32, keyP, keyLength,
                    messageP, length, outputP, outputLength, expand);
}

int PalmTlsArmletHkdfSha384(const byte *keyP, word32 keyLength,
    const byte *messageP, word32 length, byte *outputP, word32 outputLength,
    int expand)
{
    if (!gHmacSha384Enabled || keyLength > PALM_TLS_ARMLET_HMAC_SHA384_KEY_MAX ||
        length > PALM_TLS_ARMLET_HMAC_SHA384_MESSAGE_MAX - (expand != 0))
        return -1;
    return HkdfHmac(PALM_TLS_ARMLET_COMMAND_HMAC_SHA384, 48, keyP, keyLength,
                    messageP, length, outputP, outputLength, expand);
}

/* Encode the TLS 1.3 HkdfLabel directly where HkdfHmac will append the
 * first block counter. Check every bound before writing any request bytes.
 * On failure wolfSSL can rebuild the label from the original inputs. */
int PalmTlsArmletExpandLabel(UInt16 digestSize, byte *outputP, word32 outputLength,
    const byte *keyP, word32 keyLength, const byte *protocolP, word32 protocolLength,
    const byte *labelP, word32 labelLength, const byte *infoP, word32 infoLength)
{
    Boolean sha384 = digestSize == 48;
    word32 limit = sha384 ? PALM_TLS_ARMLET_HMAC_SHA384_MESSAGE_MAX :
                            PALM_TLS_ARMLET_HMAC_MESSAGE_MAX;
    /* Four bytes of lengths and one byte for the counter. */
    limit -= 5;
    if (!gRequestP || !outputP || !outputLength || outputLength > digestSize ||
        (sha384 ? !gHmacSha384Enabled : (!gHmacSha256Enabled || digestSize != 32)) ||
        keyLength > (sha384 ? PALM_TLS_ARMLET_HMAC_SHA384_KEY_MAX :
                              PALM_TLS_ARMLET_HMAC_KEY_MAX) ||
        (!keyP && keyLength) || (!protocolP && protocolLength) ||
        (!labelP && labelLength) || (!infoP && infoLength) ||
        protocolLength > limit || labelLength > limit - protocolLength ||
        infoLength > limit - protocolLength - labelLength)
        return -1;

    byte *data = gRequestP->right;
    data[0] = 0;
    data[1] = (byte)outputLength;
    data[2] = (byte)(protocolLength + labelLength);
    if (protocolLength) MemMove(data + 3, protocolP, protocolLength);
    if (labelLength) MemMove(data + 3 + protocolLength, labelP, labelLength);
    UInt16 pos = (UInt16)(3 + protocolLength + labelLength);
    data[pos++] = (byte)infoLength;
    if (infoLength) MemMove(data + pos, infoP, infoLength);
    return HkdfHmac(sha384 ? PALM_TLS_ARMLET_COMMAND_HMAC_SHA384 :
                             PALM_TLS_ARMLET_COMMAND_HMAC_SHA256,
        digestSize, keyP, keyLength, data, pos + infoLength,
        outputP, outputLength, 1);
}
#endif

/* A failed native call leaves the operands intact for wolfSSL's fallback,
 * including when the destination aliases either operand. */
int PalmTlsArmletEd25519Field(void *outputP, const void *leftP,
                            const void *rightP, word32 operation)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    const UInt16 size = PALM_TLS_ARMLET_ED25519_FIELD_BYTES;
    if (!gEd25519FieldEnabled || !requestP) return 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_ED25519_FIELD;
    requestP->leftUsed = (UInt8)operation;
    requestP->rightUsed = 0;
    MemMove(requestP->left, leftP, size);
    if (operation == PALM_TLS_ARMLET_ED25519_MUL)
        MemMove(requestP->right, rightP, size);
    UInt32 status = PceNativeCall(gArmletEntryP, requestP);
    if (status == PALM_TLS_ARMLET_SUCCESS)
        MemMove(outputP, requestP->output, size);
    MemSet(requestP->left, size, 0);
    MemSet(requestP->right, size, 0);
    MemSet(requestP->output, size, 0);
    return status == PALM_TLS_ARMLET_SUCCESS;
}

void PalmTlsArmletAesGcmSetKey(Aes *aesP, const byte *keyP, word32 length)
{
    UInt16 index;
    Int16 freeSlot = -1;
    if (aesP == 0 || keyP == 0 || (gArmletChecked && !gArmletEnabled)) return;
    if (length != 16 && length != 32) {
        PalmTlsArmletAesGcmFree(aesP);
        return;
    }
    for (index = 0; index < PALM_TLS_ARMLET_AES_KEY_SLOTS; index++) {
        if (gAesKeys[index].aesP == aesP) {
            ClearAesKey(&gAesKeys[index]);
            freeSlot = (Int16)index;
            break;
        }
        if (freeSlot < 0 && gAesKeys[index].aesP == 0)
            freeSlot = (Int16)index;
    }
    if (freeSlot < 0) return;
    gAesKeys[freeSlot].aesP = aesP;
    gAesKeys[freeSlot].length = (UInt8)length;
    gAesKeys[freeSlot].firstRecord = true;
    MemMove(gAesKeys[freeSlot].key, keyP, length);
}

void PalmTlsArmletAesGcmFree(Aes *aesP)
{
    UInt16 index;
    if (aesP == 0) return;
    for (index = 0; index < PALM_TLS_ARMLET_AES_KEY_SLOTS; index++) {
        if (gAesKeys[index].aesP == aesP) {
            ClearAesKey(&gAesKeys[index]);
            return;
        }
    }
}

static PalmTlsArmletAesKey *FindAesKey(Aes *aesP)
{
    UInt16 index;
    for (index = 0; index < PALM_TLS_ARMLET_AES_KEY_SLOTS; index++)
        if (gAesKeys[index].aesP == aesP) return &gAesKeys[index];
    return 0;
}

#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
/* Publish the native cache and wolfSSL's portable schedule together.
 * Returning zero leaves wc_AesGcmSetKey responsible for both paths. */
int PalmTlsArmletAesGcmPrepare(Aes *aesP, const byte *keyP, word32 length,
                              byte *scheduleP, byte *hashP)
{
    if (!gArmletEnabled || !gAesGcmPrepareEnabled || !gRequestP ||
        !aesP || !keyP || !scheduleP || !hashP || (length != 16 && length != 32))
        return 0;
    PalmTlsArmletAesKey *slot = FindAesKey(aesP);
    if (slot)
        ClearAesKey(slot);
    else
        slot = FindAesKey(0); /* Unowned slot. */
    if (!slot) return 0;
    slot->cacheAllocation = WolfPalmMalloc(AES_CACHE_ALLOCATION);
    if (!slot->cacheAllocation) return 0;
    Boolean ok = CallAesGcmPrepare(keyP, (UInt8)length);
    if (ok) {
        UInt8 *cache = (UInt8 *)gRequestP + PALM_TLS_ARMLET_GCM_PREPARE_CACHE_OFFSET;
        MemMove(slot->cacheAllocation + (-(UInt32)slot->cacheAllocation & 3UL),
                cache + (-(UInt32)cache & 3UL), PALM_TLS_ARMLET_GCM_CACHE_BYTES);
        MemMove(scheduleP, gRequestP->output, PALM_TLS_ARMLET_GCM_SCHEDULE_BYTES);
        MemMove(hashP, gRequestP->output + PALM_TLS_ARMLET_GCM_SCHEDULE_BYTES, 16);
        slot->aesP = aesP;
        slot->length = (UInt8)length;
        slot->firstRecord = false;
    } else {
        ClearAesKey(slot);
    }
    MemSet(gRequestP, sizeof(*gRequestP), 0);
    return ok;
}
#endif

int PalmTlsArmletAesGcmCrypt(Aes *aesP, byte *outputP, const byte *inputP,
                            word32 length, const byte *ivP, word32 ivLength,
                            byte *tagP, word32 tagLength, const byte *aadP,
                            word32 aadLength, int decrypt, int *resultP)
{
    PalmTlsArmletAesKey *keyP = FindAesKey(aesP);
    if (!gArmletEnabled || gRequestP == 0 || aesP == 0 || keyP == 0 || resultP == 0 ||
        ivP == 0 || ivLength != 12 || tagP == 0 || tagLength == 0 || tagLength > 16 ||
        length > PALM_TLS_ARMLET_GCM_RECORD_MAX_LENGTH ||
        aadLength > PALM_TLS_ARMLET_GCM_RECORD_MAX_LENGTH ||
        (aadLength != 0 && aadP == 0) ||
        (length != 0 && (inputP == 0 || outputP == 0))) return 0;

    UInt32 status = CallAesGcmRecord(keyP, ivP, inputP, outputP,
                                     length, aadP, aadLength, tagP, (UInt8)tagLength,
                                     decrypt != 0);
    *resultP = status == PALM_TLS_ARMLET_SUCCESS ? 0 :
        status == PALM_TLS_ARMLET_AUTH_FAILED && decrypt ? AES_GCM_AUTH_E : BAD_STATE_E;
    return 1;
}

int PalmTlsArmletChaChaPolyEnabled(void)
{
    return gArmletEnabled && gChaChaPolyEnabled;
}

/* Returns 0 to leave the record to wolfSSL. Otherwise *resultP is 0, or
 * MAC_CMP_FAILED_E for a record whose tag does not match. */
int PalmTlsArmletChaChaPoly(const word32 *stateP, byte *outputP,
                            const byte *inputP, word32 length,
                            const byte *aadP, word32 aadLength, byte *tagP,
                            int decrypt, int *resultP)
{
    UInt32 status;
    if (!PalmTlsArmletChaChaPolyEnabled() || gRequestP == 0 ||
        stateP == 0 || tagP == 0 || resultP == 0 ||
        length > PALM_TLS_ARMLET_CHACHA_MAX_LENGTH ||
        aadLength > PALM_TLS_ARMLET_CHACHA_MAX_LENGTH ||
        (aadLength != 0 && aadP == 0) ||
        (length != 0 && (inputP == 0 || outputP == 0))) return 0;
    status = CallChaChaPoly(stateP, outputP, inputP, length, aadP, aadLength,
        tagP, decrypt != 0);
    *resultP = status == PALM_TLS_ARMLET_SUCCESS ? 0
        : status == PALM_TLS_ARMLET_AUTH_FAILED && decrypt ? MAC_CMP_FAILED_E
        : BAD_STATE_E;
    return 1;
}

void PalmTlsArmletDisable(void)
{
    ClearAesKeys();
    if (gArmletStatus != palmTlsArmUnavailable)
        gArmletStatus = palmTlsArmSelfTestFailed;
    gArmletEnabled = false;
#if defined(PALM_WOLFSSL_WIDE_CERTS) && !defined(PALM_WOLFSSL_BROWSER)
    gHmacSha256Enabled = false;
    gHmacSha384Enabled = false;
    gAesGcmPrepareEnabled = false;
#endif
#ifdef WOLFSSL_SHA384
    gSha512Enabled = false;
#endif
    gChaChaPolyEnabled = false;
    gEd25519FieldEnabled = false;
    gRawP256PointP = 0;
}

#if defined(PALM_WOLFSSL_RSA4096) && defined(WOLFSSL_RSA_VERIFY_ONLY)
#ifdef PALM_WOLFSSL_BROWSER
#define PALM_TLS_RSA_BRIDGE __attribute__((section(".rsa_armlet"), noinline))
#else
#define PALM_TLS_RSA_BRIDGE
#endif

/* Test on first use so ECDSA-only connections pay no RSA setup cost. */
PALM_TLS_RSA_BRIDGE
static Boolean RunRsa65537KnownAnswer(void)
{
    /* 2^65537 mod (2^2048 - 159) = 2 * 159^32, in Palm TFM digits. */
    static const UInt8 expected[] = {
        0x58, 0x02, 0x2a, 0xa3, 0x74, 0x90, 0x70, 0x13, 0xce, 0x49,
        0x14, 0x58, 0x60, 0xbb, 0x6e, 0x89, 0x06, 0xc6, 0xdf, 0x45,
        0x4d, 0x96, 0x41, 0x9b, 0xac, 0xba, 0x78, 0x62, 0x08, 0x11
    };
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = 64;
    requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_RSA_PUBLIC_65537;
    MemSet(requestP->left, 256, 0);
    requestP->left[1] = 2;
    MemSet(requestP->right, 256, 0xff);
    requestP->right[1] = 0x61;
    MemSet(requestP->output, sizeof(expected), 0);
    return PceNativeCall(gArmletEntryP, requestP) == sizeof(expected) / 2 &&
        MemCmp(requestP->output, expected, sizeof(expected)) == 0;
}

PALM_TLS_RSA_BRIDGE
int PalmTlsArmletRsaPublic65537(mp_int *valueP, const mp_int *exponentP,
    const mp_int *modulusP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (!gArmletEnabled || !gArmletEntryP || !requestP ||
        !valueP || !exponentP || !modulusP ||
        valueP == exponentP || valueP == modulusP ||
        valueP->sign != FP_ZPOS || modulusP->sign != FP_ZPOS ||
        exponentP->sign != FP_ZPOS || exponentP->used != 2 ||
        exponentP->dp[0] != 1 || exponentP->dp[1] != 1)
        return FP_VAL;
    int digits = modulusP->used;
    if ((digits != 128 && digits != 192 && digits != 256) ||
        !(modulusP->dp[0] & 1) || !(modulusP->dp[digits - 1] & 0x8000) ||
        valueP->used < 0 || valueP->used > digits)
        return FP_VAL;
    if (!gRsa65537Status)
        gRsa65537Status = RunRsa65537KnownAnswer() ? 1 : 2;
    if (gRsa65537Status != 1) return FP_VAL;

    /* Stage both operands. On rejection wolfSSL needs the original value. */
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = digits / 2;
    requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_RSA_PUBLIC_65537;
    MemMove(requestP->left, valueP->dp, valueP->used * 2);
    if (valueP->used < digits)
        MemSet(requestP->left + valueP->used * 2, (digits - valueP->used) * 2, 0);
    MemMove(requestP->right, modulusP->dp, digits * 2);
    UInt32 used = PceNativeCall(gArmletEntryP, requestP);
    if (used > (UInt32)digits) return FP_VAL;
    if (used) MemMove(valueP->dp, requestP->output, used * 2);
    for (UInt16 i = (UInt16)used; i < valueP->used; i++) valueP->dp[i] = 0;
    valueP->used = (int)used;
    return FP_OKAY;
}

#endif /* PALM_WOLFSSL_RSA4096 && WOLFSSL_RSA_VERIFY_ONLY */

#if defined(PALM_WOLFSSL_WIDE_CERTS) && defined(WOLFSSL_RSA_VERIFY_ONLY)
/* The variable-width reduction is used only for public verification. */
static Boolean gVerifyP384;

void PalmTlsArmletVerifyP384(int enabled)
{
    gVerifyP384 = enabled != 0;
}

static UInt32 CallRsaArithmetic(fp_int *leftP, fp_int *rightP,
    fp_int *outputP, UInt8 command)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = 0;
    requestP->rightUsed = 0;
    requestP->command = command;
    PutRequest32(requestP->left + PALM_TLS_ARMLET_RSA_INPUT_A, (UInt32)leftP->dp);
    PutRequest32(requestP->left + PALM_TLS_ARMLET_RSA_INPUT_B, (UInt32)rightP->dp);
    PutRequest32(requestP->left + PALM_TLS_ARMLET_RSA_OUTPUT, (UInt32)outputP->dp);
    PutRequest32(requestP->left + PALM_TLS_ARMLET_RSA_USED_A, leftP->used);
    PutRequest32(requestP->left + PALM_TLS_ARMLET_RSA_USED_B, rightP->used);
    return PceNativeCall(gArmletEntryP, requestP);
}

int PalmTlsArmletRsaReduce(fp_int *valueP, fp_int *modulusP)
{
    if (!gArmletEnabled || !gArmletEntryP || !gRequestP ||
        !valueP || !modulusP || valueP == modulusP ||
        valueP->sign != FP_ZPOS || modulusP->sign != FP_ZPOS)
        return FP_VAL;
    Int16 digits = modulusP->used;
    if ((digits != PALM_TLS_ARMLET_RSA_MAX_DIGITS && digits != 128 &&
            !(digits == 24 && gVerifyP384)) ||
        valueP->used < 0 || valueP->used > 2 * digits)
        return FP_VAL;
    UInt32 used = CallRsaArithmetic(valueP, modulusP, valueP,
        PALM_TLS_ARMLET_COMMAND_RSA_REDUCE);
    if (used > (UInt16)digits) return FP_VAL;
    for (UInt16 i = (UInt16)used; i < valueP->used; i++) valueP->dp[i] = 0;
    valueP->used = (Int16)used;
    return FP_OKAY;
}
#endif

int PalmTlsArmletMultiply(fp_int *leftP, fp_int *rightP, fp_int *outputP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt32 used;
    UInt16 oldUsed;
    UInt16 index;
    if (!gArmletEnabled || gArmletEntryP == 0 || requestP == 0 ||
        leftP == 0 || rightP == 0 ||
        outputP == 0 ||
        leftP->used < 0 || rightP->used < 0)
        return FP_VAL;
#if defined(PALM_WOLFSSL_WIDE_CERTS) && defined(WOLFSSL_RSA_VERIFY_ONLY)
    if (((UInt32)leftP->used + rightP->used >= PALM_TLS_ARMLET_MAX_DIGITS ||
         (gVerifyP384 && leftP->used >= 12 && rightP->used >= 12)) &&
        leftP->used <= PALM_TLS_ARMLET_RSA_MAX_DIGITS &&
        rightP->used <= PALM_TLS_ARMLET_RSA_MAX_DIGITS) {
        used = CallRsaArithmetic(leftP, rightP, outputP,
            PALM_TLS_ARMLET_COMMAND_RSA_MULTIPLY);
        if (used >= FP_SIZE) return FP_VAL;
        for (index = (UInt16)used; index < (UInt16)outputP->used; index++)
            outputP->dp[index] = 0;
        outputP->used = (Int16)used;
        outputP->sign = used && leftP->sign != rightP->sign ? FP_NEG : FP_ZPOS;
        return FP_OKAY;
    }
#endif
    if (leftP->used > 255 || rightP->used > 255) return FP_VAL;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = (UInt8)leftP->used;
    requestP->rightUsed = (UInt8)rightP->used;
    requestP->command = PALM_TLS_ARMLET_COMMAND_MULTIPLY;
    MemMove(requestP->left, leftP->dp,
        leftP->used * sizeof(fp_digit));
    MemMove(requestP->right, rightP->dp,
        rightP->used * sizeof(fp_digit));
    used = PceNativeCall(gArmletEntryP, requestP);
    if (used == PALM_TLS_ARMLET_ERROR || used >= FP_SIZE) {
        return FP_VAL;
    }
    oldUsed = outputP->used;
    outputP->used = (Int16)used;
    outputP->sign = leftP->sign == rightP->sign ? FP_ZPOS : FP_NEG;
    if (used != 0)
        MemMove(outputP->dp, requestP->output,
            used * sizeof(fp_digit));
    for (index = (UInt16)used; index < oldUsed; index++)
        outputP->dp[index] = 0;
    if (used == 0) outputP->sign = FP_ZPOS;
    return FP_OKAY;
}

/* Exact domain checks also gate the generic equation-only wolfSSL hook. */
static const UInt16 kP256PrimeDigits[16] = {
    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0xffff, 0xffff
};
static Boolean MatchesP256Digits(const fp_int *valueP, const UInt16 *digitsP)
{
    UInt16 index;
    if (!valueP || valueP->sign != FP_ZPOS || valueP->used != 16) return false;
    for (index = 0; index < 16; index++)
        if (valueP->dp[index] != digitsP[index]) return false;
    return true;
}
static Boolean IsP256Modulus(const fp_int *modulusP)
{
    return MatchesP256Digits(modulusP, kP256PrimeDigits);
}
static Boolean P256CoordinateInRange(const fp_int *valueP)
{
    Int16 index;
    if (!valueP || valueP->sign != FP_ZPOS || valueP->used < 0 ||
        valueP->used > 16) return false;
    if (valueP->used < 16) return true;
    for (index = 15; index >= 0; index--) {
        if (valueP->dp[index] < kP256PrimeDigits[index]) return true;
        if (valueP->dp[index] > kP256PrimeDigits[index]) return false;
    }
    return false;
}

static Boolean WriteBigEndian256(UInt8 *bytesP, const fp_int *valueP)
{
    if (valueP == 0 || valueP->sign != FP_ZPOS ||
        valueP->used < 0 || valueP->used > 16)
        return false;
    /* The request is word aligned. Reverse the 16-bit digit order and
     * write only the missing leading zeros, without calling MemSet or
     * reading the unused tail of a TFM value. */
    const fp_digit *digitP = valueP->dp;
    UInt8 *endP = bytesP + 32;
    UInt16 count = (UInt16)valueP->used;
    while (count--) {
        UInt16 digit = *digitP++;
#if defined(__m68k__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        endP -= 2;
        __builtin_memcpy(__builtin_assume_aligned(endP, 2), &digit, 2);
#else
        *--endP = (UInt8)digit;
        *--endP = (UInt8)(digit >> 8);
#endif
    }
    while (endP != bytesP) {
        *--endP = 0;
        *--endP = 0;
    }
    return true;
}

/* Return 1 only when the native implementation handled this call. An unknown
 * native status always falls back, never silently accepts a public key. */
static int NativeP256Equation(const ecc_point *pointP, int *resultP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt32 status;
    if (!WriteBigEndian256(requestP->right, pointP->x) ||
        !WriteBigEndian256(requestP->right + 32, pointP->y)) return 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_VALIDATE;
    status = PceNativeCall(gArmletEntryP, requestP);
    if (status == PALM_TLS_ARMLET_P256_SUCCESS) *resultP = MP_OKAY;
    else if (status == PALM_TLS_ARMLET_P256_INVALID_POINT) *resultP = IS_POINT_E;
    else return 0;
    return 1;
}

int PalmTlsArmletP256Validate(const ecc_point *pointP, int *resultP)
{
    if (!gArmletEnabled || !gArmletEntryP || !gRequestP || !resultP ||
        !pointP || !pointP->x || !pointP->y || !pointP->z) return 0;
    /* Match wc_ecc_is_point's order and errors, including negative and wide
     * integers; no normalization/reduction is allowed before these checks. */
    if (!P256CoordinateInRange(pointP->x) ||
        !P256CoordinateInRange(pointP->y)) {
        *resultP = ECC_OUT_OF_RANGE_E;
        return 1;
    }
    if (fp_cmp_d((fp_int *)pointP->z, 1) != FP_EQ ||
        pointP->z->sign != FP_ZPOS) {
        *resultP = ECC_BAD_ARG_E;
        return 1;
    }
    return NativeP256Equation(pointP, resultP);
}

int PalmTlsArmletP256IsPoint(const ecc_point *pointP, const mp_int *aP,
    const mp_int *bP, const mp_int *primeP, int *resultP)
{
    static const UInt16 aDigits[16] = {
        0xfffc, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0001, 0x0000, 0xffff, 0xffff
    };
    static const UInt16 bDigits[16] = {
        0x604b, 0x27d2, 0x3c3e, 0x3bce, 0xb0f6, 0xcc53, 0x06b0, 0x651d, 0x86bc, 0x7698, 0xbd55, 0xb3eb, 0x93e7, 0xaa3a, 0x35d8, 0x5ac6
    };
    if (!gArmletEnabled || !gArmletEntryP || !gRequestP || !resultP ||
        !pointP || !IsP256Modulus(primeP) ||
        !MatchesP256Digits(aP, aDigits) || !MatchesP256Digits(bP, bDigits) ||
        !P256CoordinateInRange(pointP->x) ||
        !P256CoordinateInRange(pointP->y)) return 0;
    /* _ecc_is_point checks only the equation, not Z. Its callers retain their
     * original infinity/range/order/private-key checks and error precedence. */
    return NativeP256Equation(pointP, resultP);
}

int PalmTlsArmletP256Multiply(const mp_int *scalarP, const ecc_point *pointP,
                             ecc_point *resultP, mp_int *modulusP, int map)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt32 nativeResult;
    int result;
    gRawP256PointP = 0;
    if (!gArmletEnabled || gArmletEntryP == 0 || requestP == 0 ||
        scalarP == 0 || pointP == 0 || resultP == 0 ||
        pointP->x == 0 || pointP->y == 0 || pointP->z == 0 ||
        resultP->x == 0 || resultP->y == 0 || resultP->z == 0 ||
        !IsP256Modulus(modulusP) ||
        fp_cmp_d((fp_int *)pointP->z, 1) != FP_EQ ||
        !WriteBigEndian256(requestP->right, pointP->x) ||
        !WriteBigEndian256(requestP->right + 32, pointP->y) ||
        !WriteBigEndian256(requestP->left, scalarP))
        return FP_VAL;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = map != 0 ? 1 : 0;
    requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_MUL;
    nativeResult = PceNativeCall(gArmletEntryP, requestP);
    MemSet(requestP->left, 32, 0);
    if (nativeResult != PALM_TLS_ARMLET_P256_SUCCESS) return FP_VAL;
    result = fp_read_unsigned_bin(resultP->x, requestP->output, 32);
    if (result == FP_OKAY)
        result = fp_read_unsigned_bin(resultP->y, requestP->output + 32, 32);
    if (result != FP_OKAY) return result;
    if (map) {
        fp_set(resultP->z, 1);
        return FP_OKAY;
    }
    result = fp_read_unsigned_bin(resultP->z, requestP->output + 64, 32);
    if (result == FP_OKAY) gRawP256PointP = resultP;
    return result;
}

int PalmTlsArmletP256Map(ecc_point *pointP, mp_int *modulusP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt32 nativeResult;
    int result;
    if (pointP != gRawP256PointP) return FP_VAL;
    gRawP256PointP = 0;
    if (!gArmletEnabled || gArmletEntryP == 0 || requestP == 0 ||
        pointP == 0 || pointP->x == 0 || pointP->y == 0 || pointP->z == 0 ||
        !IsP256Modulus(modulusP) || fp_cmp_d(pointP->z, 0) == FP_EQ ||
        !WriteBigEndian256(requestP->right, pointP->x) ||
        !WriteBigEndian256(requestP->right + 32, pointP->y) ||
        !WriteBigEndian256(requestP->right + 64, pointP->z))
        return MP_READ_E;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = 0;
    requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_MAP;
    nativeResult = PceNativeCall(gArmletEntryP, requestP);
    if (nativeResult != PALM_TLS_ARMLET_P256_SUCCESS) return MP_READ_E;
    result = fp_read_unsigned_bin(pointP->x, requestP->output, 32);
    if (result == FP_OKAY)
        result = fp_read_unsigned_bin(pointP->y, requestP->output + 32, 32);
    if (result != FP_OKAY) return MP_READ_E;
    fp_set(pointP->z, 1);
    return FP_OKAY;
}

/* Fixed-size TFM only. wolfSSL retains the original sample for a retry
 * until all three imports succeed. Clear both copies in the request. */
#ifdef PALM_WOLFSSL_BROWSER
__attribute__((section(".p256_agreement_bridge")))
#endif
int PalmTlsArmletP256KeyGen(const UInt8 *sampleP, mp_int *kP, ecc_point *pubP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    Boolean ok = false;
    if (!gArmletEnabled || !gArmletEntryP || !requestP ||
        !sampleP || !kP || !pubP)
        return false;
    gRawP256PointP = 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_KEYGEN;
    MemMove(requestP->left, sampleP, 40);
    if (PceNativeCall(gArmletEntryP, requestP) == PALM_TLS_ARMLET_P256_SUCCESS &&
        fp_read_unsigned_bin(kP, requestP->output, 32) == FP_OKAY &&
        fp_read_unsigned_bin(pubP->x, requestP->output + 32, 32) == FP_OKAY &&
        fp_read_unsigned_bin(pubP->y, requestP->output + 64, 32) == FP_OKAY) {
        fp_set(pubP->z, 1);
        ok = true;
    }
    MemSet(requestP->left, 40, 0);
    MemSet(requestP->output, 96, 0);
    return ok;
}

/* wolfSSL has selected the built-in P-256 domain. Use command 1's mapped
 * result directly, keeping the projective point entirely on ARM. Return
 * false without touching the caller's buffer if wolfSSL should retry. */
#ifdef PALM_WOLFSSL_BROWSER
__attribute__((section(".p256_agreement_bridge")))
#endif
int PalmTlsArmletP256Agree(const mp_int *scalarP, const ecc_point *pointP,
                           UInt8 *outputP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    UInt16 index;
    UInt8 nonzero = 0;
    if (!gArmletEnabled || !gArmletEntryP || !requestP || !outputP || !pointP)
        return false;
    const fp_int *zP = pointP->z;
    if (!zP || zP->sign != FP_ZPOS || fp_cmp_d((fp_int *)zP, 1) != FP_EQ ||
        !P256CoordinateInRange(pointP->x) ||
        !P256CoordinateInRange(pointP->y) ||
        !WriteBigEndian256(requestP->right, pointP->x) ||
        !WriteBigEndian256(requestP->right + 32, pointP->y) ||
        !WriteBigEndian256(requestP->left, scalarP))
        return false;

    gRawP256PointP = 0;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = 1;
    requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_MUL;
    if (PceNativeCall(gArmletEntryP, requestP) == PALM_TLS_ARMLET_P256_SUCCESS) {
        /* The kernel rejects Z = 0. Also retain wolfSSL's affine infinity
         * check over both coordinates. A finite point can have X = 0. */
        for (index = 0; index < 64; index++) nonzero |= requestP->output[index];
        if (nonzero) MemMove(outputP, requestP->output, 32);
    }
    MemSet(requestP->left, 32, 0);
    MemSet(requestP->output, 64, 0);
    return nonzero != 0;
}

static Boolean IsP256Order(const mp_int *orderP)
{
    static const UInt16 digits[16] = {
        0x2551, 0xfc63, 0xcac2, 0xf3b9, 0x9e84, 0xa717, 0xfaad, 0xbce6,
        0xffff, 0xffff, 0xffff, 0xffff, 0x0000, 0x0000, 0xffff, 0xffff
    };
    UInt16 index;
    if (orderP == 0 || orderP->sign != FP_ZPOS || orderP->used != 16)
        return false;
    for (index = 0; index < 16; index++)
        if (orderP->dp[index] != digits[index]) return false;
    return true;
}

int PalmTlsArmletP256OrderScalars(const mp_int *digestP, const mp_int *rP,
    const mp_int *sP, mp_int *inverseP, mp_int *u1P, mp_int *u2P,
    const mp_int *orderP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    int result;
    if (!gArmletEnabled || gArmletEntryP == 0 || requestP == 0 ||
        inverseP == 0 || u1P == 0 || u2P == 0 || !IsP256Order(orderP) ||
        !WriteBigEndian256(requestP->left, digestP) ||
        !WriteBigEndian256(requestP->left + 32, rP) ||
        !WriteBigEndian256(requestP->left + 64, sP)) return MP_VAL;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_ORDER;
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_SUCCESS)
        return MP_READ_E;
    /* wolfSSL aliases u1 with digest and u2 with inverse in its normal
     * verifier. Marshal every input first, then write inverse before u2. */
    result = fp_read_unsigned_bin(inverseP, requestP->output + 64, 32);
    if (result == FP_OKAY) result = fp_read_unsigned_bin(u1P, requestP->output, 32);
    if (result == FP_OKAY) result = fp_read_unsigned_bin(u2P, requestP->output + 32, 32);
    return result == FP_OKAY ? MP_OKAY : MP_READ_E;
}

/* The caller has identified the built-in P-256 domain. Keep u1 and u2 in
 * the existing ARM request instead of converting them back to mp_int and
 * allocating generic curve parameters and working points. Return false
 * for unsupported inputs or native errors so wolfSSL retains its errors. */
#ifdef PALM_WOLFSSL_BROWSER
__attribute__((section(".p256_verify_bridge")))
#endif
int PalmTlsArmletVerifyP256Hash(const UInt8 *hashP, UInt32 length,
    const mp_int *rP, const mp_int *sP, const ecc_point *peerP, int *verifiedP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (!gArmletEnabled || !gArmletEntryP || !requestP ||
        peerP->z->sign != FP_ZPOS || fp_cmp_d(peerP->z, 1) != FP_EQ ||
        !P256CoordinateInRange(peerP->x) || !P256CoordinateInRange(peerP->y) ||
        !WriteBigEndian256(requestP->left + 32, rP) ||
        !WriteBigEndian256(requestP->left + 64, sP))
        return false;

    int equation;
    if (!NativeP256Equation(peerP, &equation) || equation != MP_OKAY)
        return false;
    /* NativeP256Equation left the two affine coordinates in right[0..63]. */
    MemMove(requestP->right + 64, requestP->right, 64);
    MemMove(requestP->right, kP256Generator, sizeof(kP256Generator));

    /* ECDSA uses the leftmost 256 bits and pads shorter digests on the left. */
    if (length > 32) length = 32;
    if (length < 32) MemSet(requestP->left, 32 - length, 0);
    MemMove(requestP->left + (32 - length), hashP, length);
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = requestP->rightUsed = 0;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_ORDER;
    PalmTlsVerifyProfileEnter(palmTlsProfileOrder);
    UInt32 status = PceNativeCall(gArmletEntryP, requestP);
    PalmTlsVerifyProfileLeave();
    if (status != PALM_TLS_ARMLET_SUCCESS) return false;

    MemMove(requestP->left + 64, requestP->left + 32, 32);
    MemMove(requestP->left, requestP->output, 64);
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_VERIFY;
    PalmTlsVerifyProfileEnter(palmTlsProfilePoint);
    status = PceNativeCall(gArmletEntryP, requestP);
    PalmTlsVerifyProfileLeave();
    if (status != PALM_TLS_ARMLET_SUCCESS || requestP->output[0] > 1)
        return false;
    *verifiedP = requestP->output[0];
    return true;
}

#ifdef PALM_WOLFSSL_BROWSER
__attribute__((section(".p256_verify_bridge")))
#endif
int PalmTlsArmletP256OrderReduce(const mp_int *valueP, mp_int *resultP,
    const mp_int *orderP)
{
    if (!gArmletEnabled || valueP == 0 || resultP == 0 ||
        !IsP256Order(orderP) || valueP->sign != FP_ZPOS ||
        valueP->used < 0 || valueP->used > 16) return MP_VAL;
    /* Every nonnegative 256-bit value is below 2*n. Keep this one comparison
     * and possible subtraction on 68K; another native crossing would cost
     * more than the bounded operation. Unsupported shapes retain mp_mod. */
    if (fp_cmp((fp_int *)valueP, (fp_int *)orderP) == FP_LT) {
        fp_copy(valueP, resultP);
        return MP_OKAY;
    }
    return fp_sub((fp_int *)valueP, (fp_int *)orderP, resultP);
}

static Boolean PrepareP256Multiply2Add(const ecc_point *leftPointP,
    const mp_int *leftScalarP, const ecc_point *rightPointP,
    const mp_int *rightScalarP, const mp_int *modulusP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (!gArmletEnabled || gArmletEntryP == 0 || requestP == 0 ||
        leftPointP == 0 || leftScalarP == 0 || rightPointP == 0 ||
        rightScalarP == 0 ||
        leftPointP->x == 0 || leftPointP->y == 0 || leftPointP->z == 0 ||
        rightPointP->x == 0 || rightPointP->y == 0 || rightPointP->z == 0 ||
        !IsP256Modulus(modulusP) ||
        fp_cmp_d((fp_int *)leftPointP->z, 1) != FP_EQ ||
        fp_cmp_d((fp_int *)rightPointP->z, 1) != FP_EQ ||
        !WriteBigEndian256(requestP->left, leftScalarP) ||
        !WriteBigEndian256(requestP->left + 32, rightScalarP) ||
        !WriteBigEndian256(requestP->right, leftPointP->x) ||
        !WriteBigEndian256(requestP->right + 32, leftPointP->y) ||
        !WriteBigEndian256(requestP->right + 64, rightPointP->x) ||
        !WriteBigEndian256(requestP->right + 96, rightPointP->y))
        return false;
    requestP->version = PALM_TLS_ARMLET_VERSION;
    requestP->leftUsed = 0;
    requestP->rightUsed = 0;
    return true;
}

int PalmTlsArmletP256Multiply2Add(const ecc_point *leftPointP,
                                 const mp_int *leftScalarP,
                                 const ecc_point *rightPointP,
                                 const mp_int *rightScalarP,
                                 ecc_point *resultP, mp_int *modulusP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (resultP == 0 || resultP->x == 0 || resultP->y == 0 || resultP->z == 0 ||
        !PrepareP256Multiply2Add(leftPointP, leftScalarP, rightPointP,
            rightScalarP, modulusP)) return FP_VAL;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_MUL2ADD;
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_P256_SUCCESS)
        return FP_VAL;
    int result = fp_read_unsigned_bin(resultP->x, requestP->output, 32);
    if (result == FP_OKAY)
        result = fp_read_unsigned_bin(resultP->y, requestP->output + 32, 32);
    if (result == FP_OKAY) fp_set(resultP->z, 1);
    return result;
}

int PalmTlsArmletP256Verify(const ecc_point *leftPointP, const mp_int *leftScalarP,
    const ecc_point *rightPointP, const mp_int *rightScalarP, const mp_int *rP,
    const mp_int *modulusP, const mp_int *orderP, int *verifiedP)
{
    PalmTlsArmletMultiplyRequest *requestP = gRequestP;
    if (verifiedP == 0 || !IsP256Order(orderP) ||
        !PrepareP256Multiply2Add(leftPointP, leftScalarP, rightPointP,
            rightScalarP, modulusP) ||
        !WriteBigEndian256(requestP->left + 64, rP)) return FP_VAL;
    requestP->command = PALM_TLS_ARMLET_COMMAND_P256_VERIFY;
    if (PceNativeCall(gArmletEntryP, requestP) != PALM_TLS_ARMLET_P256_SUCCESS ||
        requestP->output[0] > 1) return FP_VAL;
    *verifiedP = requestP->output[0];
    return FP_OKAY;
}
