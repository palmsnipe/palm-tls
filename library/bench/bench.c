/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "bench.h"
#ifdef PALMOS
#define BUFFER_ADDRESS(ctx, member) ((unsigned long)(ctx)->member)
#define COPY(d,s,n) MemMove((d),(s),(n))
#define ZERO(d,n) MemSet((d),(n),0)
#define CMP(a,b,n) MemCmp((a),(b),(n))
#define FORMAT StrPrintF
#else
#include <stddef.h>
#define BUFFER_ADDRESS(ctx, member) ((unsigned long)offsetof(BenchContext, member))
#include <stdio.h>
#include <string.h>
#define COPY(d,s,n) memcpy((d),(s),(n))
#define ZERO(d,n) memset((d),0,(n))
#define CMP(a,b,n) memcmp((a),(b),(n))
#define FORMAT sprintf
#endif
#include "bench_vectors.inc"

enum { multiply, fixed, general, raw, mapping, verify, sha, encrypt, decrypt,
       field, chacha, firstEncrypt, firstDecrypt };
#ifdef PALMOS
__attribute__((section(".text.bench_cases")))
#endif
const BenchCase BenchCases[] = {
    {"multiply_256", multiply, 16},
    {"multiply_2048", multiply, 128},
    {"p256_field_multiply", field, PALM_TLS_ARMLET_FIELD_MULTIPLY},
    {"p256_field_square", field, PALM_TLS_ARMLET_FIELD_SQUARE},
    {"p256_field_reduce", field, PALM_TLS_ARMLET_FIELD_REDUCE},
    {"p256_fixed_affine", fixed, 0},
    {"p256_general_affine", general, 0},
    {"p256_fixed_raw", raw, 0},
    {"p256_map", mapping, 0},
    {"p256_mul2add", verify, 0},
    {"p256_mul2add_generator", verify, 1},
    {"p256_mul2add_generator_right", verify, 2},
    {"sha256_1_block", sha, 1},
    {"sha256_8_blocks", sha, 8},
    {"gcm_encrypt_16", encrypt, 16},
    {"gcm_encrypt_512", encrypt, 512},
    {"gcm_encrypt_4096", encrypt, 4096},
    {"gcm_encrypt_16384", encrypt, 16384},
    {"gcm_decrypt_16", decrypt, 16},
    {"gcm_decrypt_512", decrypt, 512},
    {"gcm_decrypt_4096", decrypt, 4096},
    {"gcm_decrypt_16384", decrypt, 16384},
    {"gcm_first_encrypt_16", firstEncrypt, 16},
    {"gcm_first_decrypt_16", firstDecrypt, 16},
    {"chacha_encrypt_16", chacha, 16},
    {"chacha_encrypt_512", chacha, 512},
    {"chacha_encrypt_4096", chacha, 4096},
    {"chacha_encrypt_16384", chacha, 16384}
};
const unsigned short BenchCaseCount = sizeof(BenchCases) / sizeof(BenchCases[0]);

static const char kScalar[] =
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
static const char kGenerator[] =
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
static const char kPublic[] =
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
static const char kShared[] =
    "2388ee990c93c4bb757203225b7786d69950d2f0de43cdf23dc71f5efaa169c8"
    "405565c3bf59e951c7193b9937f92b47ae91b304e082e9c8fef0e87c9391b61d";
static const char kInitial[] =
    "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19";

static unsigned char Nibble(char ch)
{
    return (unsigned char)(ch <= '9' ? ch - '0' : ch - 'a' + 10);
}

static void Hex(unsigned char *out, const char *hex, unsigned short size)
{
    unsigned short i;
    for (i = 0; i < size; i++) out[i] = (unsigned char)
        ((Nibble(hex[i * 2]) << 4) | Nibble(hex[i * 2 + 1]));
}

static unsigned long Little32(const unsigned char *p)
{
    return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
        ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

static void PutBig32(unsigned char *p, unsigned long value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}

static unsigned short RecordVector(unsigned short length)
{
    return length == 16 ? 0 : length == 512 ? 1 : length == 4096 ? 2 : 3;
}

static int GcmRecord(BenchContext *context, const BenchCase *test, int initialize)
{
    static const unsigned char key[16] = {0}, nonce[12] = {0};
    unsigned char *r = context->request;
    unsigned char *left = r + PALM_TLS_ARMLET_LEFT_OFFSET;
    unsigned long input = BUFFER_ADDRESS(context, record);
    unsigned long cache = (BUFFER_ADDRESS(context, gcmCache) + 3UL) & ~3UL;
    int opening = test->kind == decrypt || test->kind == firstDecrypt;
    r[1] = sizeof(key);
    r[2] = 16;
    r[3] = PALM_TLS_ARMLET_COMMAND_AES_GCM_CACHED_RECORD;
    left[PALM_TLS_ARMLET_GCM_RECORD_DECRYPT] = (unsigned char)opening;
    left[PALM_TLS_ARMLET_GCM_CACHE_INIT] = (unsigned char)initialize;
    PutBig32(left + PALM_TLS_ARMLET_GCM_CACHE_ADDRESS, cache);
    if (initialize)
        COPY(left + PALM_TLS_ARMLET_GCM_RECORD_KEY, key, sizeof(key));
    COPY(left + PALM_TLS_ARMLET_GCM_RECORD_NONCE, nonce, sizeof(nonce));
    PutBig32(left + PALM_TLS_ARMLET_GCM_RECORD_INPUT, input);
    PutBig32(left + PALM_TLS_ARMLET_GCM_RECORD_OUTPUT, input + BENCH_RECORD_BYTES);
    PutBig32(left + PALM_TLS_ARMLET_GCM_RECORD_LENGTH, test->size);
    PutBig32(left + PALM_TLS_ARMLET_GCM_RECORD_AAD, input + 2 * BENCH_RECORD_BYTES);
    PutBig32(left + PALM_TLS_ARMLET_GCM_RECORD_AAD_LENGTH, 13);
    if (opening)
        COPY(left + PALM_TLS_ARMLET_GCM_RECORD_TAG,
             kGcmVectors[RecordVector(test->size)].decrypt, 16);
    if (context->invoke(context) != PALM_TLS_ARMLET_SUCCESS) return 0;
    if (!opening)
        COPY(context->gcmTag, left + PALM_TLS_ARMLET_GCM_RECORD_TAG, 16);
    return 1;
}

int BenchPrepare(BenchContext *context, const BenchCase *test)
{
    unsigned char *r = context->request;
    unsigned char *left = r + PALM_TLS_ARMLET_LEFT_OFFSET;
    unsigned char *right = r + PALM_TLS_ARMLET_RIGHT_OFFSET;
    unsigned short i;
    ZERO(r, sizeof(context->request));
    r[0] = PALM_TLS_ARMLET_VERSION;
    switch (test->kind) {
    case field:
        r[3] = PALM_TLS_ARMLET_COMMAND_P256_FIELD;
        r[1] = (unsigned char)test->size;
        r[2] = BENCH_FIELD_ITERATIONS;
        /* Raw canonical residues; conversion is outside these workloads. */
        Hex(left, kScalar, 32);
        Hex(right, "eeabcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567", 32);
        break;
    case multiply:
        r[1] = r[2] = (unsigned char)test->size;
        r[3] = PALM_TLS_ARMLET_COMMAND_MULTIPLY;
        for (i = 0; i < test->size * 2; i++) left[i] = right[i] = 255;
        break;
    case sha:
        r[3] = PALM_TLS_ARMLET_COMMAND_SHA256_TRANSFORM;
        r[2] = (unsigned char)test->size;
        Hex(left, kInitial, 32);
        if (test->size == 1) {
            right[0] = 'a'; right[1] = 'b'; right[2] = 'c';
            right[3] = 128; right[63] = 24;
        }
        break;
    case chacha: {
        static const unsigned char state[64] = {
            'e','x','p','a','n','d',' ','3','2','-','b','y','t','e',' ','k',
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
            16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
            0,0,0,0,
            0,1,2,3,4,5,6,7,8,9,10,11
        };
        unsigned short i;
        unsigned long inAddr = BUFFER_ADDRESS(context, record);
        r[3] = PALM_TLS_ARMLET_COMMAND_CHACHA_POLY;
        left[0] = 0;
        for (i = 0; i < 64; i++) context->chachaState[i] = state[i];
        for (i = 0; i < 16; i++)
            PutBig32(left + 4 + i * 4, Little32(state + i * 4));
        PutBig32(left + PALM_TLS_ARMLET_CHACHA_INPUT_OFFSET, inAddr);
        PutBig32(left + PALM_TLS_ARMLET_CHACHA_OUTPUT_OFFSET, inAddr + BENCH_RECORD_BYTES);
        PutBig32(left + PALM_TLS_ARMLET_CHACHA_LENGTH_OFFSET, test->size);
        PutBig32(left + PALM_TLS_ARMLET_CHACHA_AAD_OFFSET, inAddr + 2 * BENCH_RECORD_BYTES);
        PutBig32(left + PALM_TLS_ARMLET_CHACHA_AAD_LENGTH_OFFSET, 13);
        for (i = 0; i < 16; i++) left[PALM_TLS_ARMLET_CHACHA_TAG_OFFSET + i] = 0;
        ZERO(context->record, sizeof(context->record));
        break;
    }
    case encrypt: case decrypt: case firstEncrypt: case firstDecrypt:
        ZERO(context->record, sizeof(context->record));
        ZERO(context->gcmCache, sizeof(context->gcmCache));
        if (test->kind == encrypt || test->kind == decrypt) {
            /* Prime once before the timer and check that first record. Clear
             * its output so the timed cache hits must write their own result. */
            if (!GcmRecord(context, test, 1) || !BenchVerify(context, test)) return 0;
            ZERO(context->record + BENCH_RECORD_BYTES, test->size);
            ZERO(left + PALM_TLS_ARMLET_GCM_RECORD_TAG, 16);
        }
        ZERO(context->gcmTag, sizeof(context->gcmTag));
        break;
    case verify:
        r[3] = PALM_TLS_ARMLET_COMMAND_P256_MUL2ADD;
        Hex(left, "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f", 32);
        Hex(left + 32, "eeabcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567", 32);
        Hex(right,
            "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c"
            "8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032", 64);
        Hex(right + 64,
            "51590b7a515140d2d784c85608668fdfef8c82fd1f5be52421554a0dc3d033ed"
            "e0c17da8904a727d8ae1bf36bf8a79260d012f00d4d80888d1d0bb44fda16da4", 64);
        if (test->size == 1) Hex(right, kGenerator, 64);
        if (test->size == 2) Hex(right + 64, kGenerator, 64);
        break;
    default:
        r[3] = PALM_TLS_ARMLET_COMMAND_P256_MUL;
        r[1] = test->kind == fixed || test->kind == general;
        Hex(left, kScalar, 32);
        Hex(right, test->kind == general ? kPublic : kGenerator, 64);
        if (test->kind == mapping) {
            if (context->invoke(context) != PALM_TLS_ARMLET_SUCCESS) return 0;
            COPY(right, r + PALM_TLS_ARMLET_OUTPUT_OFFSET, 96);
            r[3] = PALM_TLS_ARMLET_COMMAND_P256_MAP;
        }
        break;
    }
    return 1;
}

int BenchOperation(BenchContext *context, const BenchCase *test)
{
    unsigned char *r = context->request;
    unsigned char *left = r + PALM_TLS_ARMLET_LEFT_OFFSET;
    if (test->kind == chacha) {
        unsigned short i;
        /* The ARMlet clears the state copy after each call. */
        for (i = 0; i < 16; i++)
            PutBig32(left + 4 + i * 4, Little32(context->chachaState + i * 4));
        return context->invoke(context) == PALM_TLS_ARMLET_SUCCESS;
    }
    if (test->kind == encrypt || test->kind == decrypt)
        return GcmRecord(context, test, 0);
    if (test->kind == firstEncrypt || test->kind == firstDecrypt)
        return GcmRecord(context, test, 1);
    return context->invoke(context) == (test->kind == multiply ?
        (BenchWord)test->size * 2 : PALM_TLS_ARMLET_SUCCESS);
}

int BenchVerify(BenchContext *context, const BenchCase *test)
{
    unsigned char *r = context->request;
    unsigned char *output = r + PALM_TLS_ARMLET_OUTPUT_OFFSET;
    unsigned char expected[64];
    unsigned short i;
    if (test->kind == field) {
        Hex(expected, kFieldVectors[test->size], 32);
        return CMP(output, expected, 32) == 0;
    }
    if (test->kind == multiply) {
        for (i = 0; i < test->size * 2; i++) {
            unsigned short digit = i == 0 ? 1 : i < test->size ? 0 :
                i == test->size ? 65534U : 65535U;
            if (output[i * 2] != (unsigned char)(digit >> 8) ||
                output[i * 2 + 1] != (unsigned char)digit) return 0;
        }
        return 1;
    }
    if (test->kind == chacha) {
        unsigned short vector = RecordVector(test->size);
        unsigned short length = test->size < 512 ? test->size : 512;
        BenchWord checksum = 2166136261UL;
        const unsigned char *tail = context->record + BENCH_RECORD_BYTES +
            test->size - length;
        for (i = 0; i < length; i++)
            checksum = (checksum ^ tail[i]) * 16777619UL;
        return checksum == kChaChaVectors[vector].tail &&
            CMP(r + PALM_TLS_ARMLET_LEFT_OFFSET +
                PALM_TLS_ARMLET_CHACHA_TAG_OFFSET,
                kChaChaVectors[vector].tag, 16) == 0;
    }
    if (test->kind == encrypt || test->kind == decrypt ||
        test->kind == firstEncrypt || test->kind == firstDecrypt) {
        if (CMP(context->record + BENCH_RECORD_BYTES, kGcmKeystream, test->size) != 0)
            return 0;
        return test->kind == decrypt || test->kind == firstDecrypt ||
            CMP(context->gcmTag, kGcmVectors[RecordVector(test->size)].encrypt, 16) == 0;
    }
    if (test->kind == sha) {
        if (test->size == 8) {
            COPY(r + PALM_TLS_ARMLET_LEFT_OFFSET, output, 32);
            ZERO(r + PALM_TLS_ARMLET_RIGHT_OFFSET, 512);
            r[2] = 1;
            r[PALM_TLS_ARMLET_RIGHT_OFFSET] = 128;
            r[PALM_TLS_ARMLET_RIGHT_OFFSET + 62] = 16;
            if (context->invoke(context) != PALM_TLS_ARMLET_SUCCESS) return 0;
        }
        Hex(expected, test->size == 1 ?
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" :
            "076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560", 32);
        return CMP(output, expected, 32) == 0;
    }
    if (test->kind == raw) {
        COPY(r + PALM_TLS_ARMLET_RIGHT_OFFSET, output, 96);
        r[3] = PALM_TLS_ARMLET_COMMAND_P256_MAP;
        if (context->invoke(context) != PALM_TLS_ARMLET_SUCCESS) return 0;
    }
    if (test->kind == verify) {
        /* Independent Python affine arithmetic; cover generator dispatch on
         * either side as well as the original two-general-point workload. */
        Hex(expected, test->size == 1 ?
            "f7ccb68c385919c05cfe74773bd8793313481eb7465876ec9080cdb64dcf1f95c"
            "6e6d78b5a93fb9d62bd045c1a2bbe96a919a9e77434f22afad455f0166f8330" :
            test->size == 2 ?
            "7084940f2100dc6533136b3f6ba090244ba8b54b1b314939d51070a802455ec79"
            "c930702fec083a5686bb1794b563ddc402f6d519a6b6a6e356836410b64be64" :
            "c9c9f6be850a89870ff43f7afa68de319f1d30746aa8909ef30d6047bfdacd3f"
            "8064364620652a48ef5dd2e02db92c82c6d68eee42d2f7bf9a5651e695d14ad5", 64);
    }
    else Hex(expected, test->kind == general ? kShared : kPublic, 64);
    return CMP(output, expected, 64) == 0;
}

static int Batch(BenchContext *context, const BenchCase *test,
                 BenchWord count, BenchWord *elapsed)
{
    BenchWord start, i;
    if (!BenchPrepare(context, test)) return 0;
    start = context->clock();
    for (i = 0; i < count; i++)
        if (!BenchOperation(context, test)) return 0;
    *elapsed = context->clock() - start;
    return BenchVerify(context, test);
}

int BenchRun(BenchContext *context, const BenchCase *test,
             BenchWord frequency, BenchWord target,
             int (*emit)(void *, const char *), void *output)
{
    BenchWord count = 1, elapsed, sample;
    BenchWord bytes = test->kind == sha ? (BenchWord)test->size * 64 :
        test->kind == encrypt || test->kind == decrypt || test->kind == firstEncrypt ||
        test->kind == firstDecrypt || test->kind == chacha ? test->size : 0;
    char row[160];
    if (!Batch(context, test, 1, &elapsed)) return 0;
    for (;;) {
        if (!Batch(context, test, count, &elapsed)) return 0;
        if (elapsed >= target || count >= 32768UL) break;
        count *= 2;
    }
    for (sample = 0; sample < BENCH_SAMPLES; sample++) {
        if (!Batch(context, test, count, &elapsed) || elapsed == 0) return 0;
        FORMAT(row, "%s,%lu,%lu,%lu,%lu,%lu\n", test->name,
            (unsigned long)sample, (unsigned long)count *
                (test->kind == field ? BENCH_FIELD_ITERATIONS : 1),
            (unsigned long)elapsed, (unsigned long)frequency, (unsigned long)bytes);
        if (!emit(output, row)) return 0;
    }
    return 1;
}
