/* Palm OS 5 ARMlet for 16-bit bignum multiplication, SHA-2 compression,
 * AES-GCM, ChaCha20-Poly1305, and complete P-256 scalar multiplication.
 * Shared numeric fields use Palm byte order. ARM-private record state can
 * use aligned native words inside the request. */

#include "armlet_abi.h"

typedef unsigned char u8;
typedef signed char s8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef u32 __attribute__((may_alias)) AliasU32;

/* In host tests, record addresses are offsets into a supplied buffer. */
#ifdef PALM_ARMLET_HOST_TEST
u8 *PalmTlsArmletHostMemory;
#define ARMLET_POINTER(address) (PalmTlsArmletHostMemory + (address))
#define ARMLET_ALIGNED(pointer) \
    ((((unsigned long)(pointer)) & 3UL) == 0UL)
#else
#define ARMLET_POINTER(address) ((u8 *)(address))
#define ARMLET_ALIGNED(pointer) ((((u32)(pointer)) & 3U) == 0U)
#endif

#ifdef PALM_ARMLET_HOST_TEST
#define ARMLET_ENTRY_ATTRIBUTES
#else
#define ARMLET_ENTRY_ATTRIBUTES __attribute__((section(".text.armlet"), used))
#endif

typedef struct Fe256 { u32 v[8]; } Fe256;
typedef struct Order256 { u32 v[8]; } Order256;
typedef struct Point256 { Fe256 x, y, z; } Point256;
typedef struct Affine256 { Fe256 x, y; } Affine256;

#ifdef PALM_ARMLET_HOST_TEST
unsigned int PalmTlsArmletFixedBaseCalls;
#endif

/* Clang lowers a few fixed-size local initializations and structure copies to
 * EABI helpers even for freestanding builds. Keep tiny local implementations
 * in the ARMlet so the extracted code image has no runtime dependencies. */
#ifndef PALM_ARMLET_HOST_TEST
void __aeabi_memclr4(void *destinationP, u32 length)
{
    volatile u32 *wordsP = (volatile u32 *)destinationP;
    while (length >= 4U) {
        *wordsP++ = 0;
        length -= 4U;
    }
}

void __aeabi_memcpy4(void *destinationP, const void *sourceP, u32 length)
{
    volatile u32 *destinationWordsP = (volatile u32 *)destinationP;
    const volatile u32 *sourceWordsP = (const volatile u32 *)sourceP;
    while (length >= 4U) {
        *destinationWordsP++ = *sourceWordsP++;
        length -= 4U;
    }
}
#endif

static const Fe256 kP = {{
    0xffffffffU, 0xffffffffU, 0xffffffffU, 0x00000000U,
    0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU
}};
static const Fe256 kR = {{
    0x00000001U, 0x00000000U, 0x00000000U, 0xffffffffU,
    0xffffffffU, 0xffffffffU, 0xfffffffeU, 0x00000000U
}};
static const Fe256 kR2 = {{
    0x00000003U, 0x00000000U, 0xffffffffU, 0xfffffffbU,
    0xfffffffeU, 0xffffffffU, 0xfffffffdU, 0x00000004U
}};
static const Fe256 kOne = {{1U, 0, 0, 0, 0, 0, 0, 0}};
static const Fe256 kZero = {{0, 0, 0, 0, 0, 0, 0, 0}};
/* The generated P-256 comb table contains affine sums in Montgomery form. */
#include "p256_comb.inc"

static __inline__ u32 ReadDigit(const volatile u8 *bytesP, u32 index)
{
    u32 offset = index * 2;
    return ((u32)bytesP[offset] << 8) | bytesP[offset + 1];
}

static __inline__ void WriteDigit(volatile u8 *bytesP, u32 index, u32 value)
{
    u32 offset = index * 2;
    bytesP[offset] = (u8)(value >> 8);
    bytesP[offset + 1] = (u8)value;
}

static __inline__ u32 ReadBigEndian32(const volatile u8 *bytesP)
{
    return ((u32)bytesP[0] << 24) | ((u32)bytesP[1] << 16) |
           ((u32)bytesP[2] << 8) | bytesP[3];
}

static __inline__ void WriteBigEndian32(volatile u8 *bytesP, u32 value)
{
    bytesP[0] = (u8)(value >> 24);
    bytesP[1] = (u8)(value >> 16);
    bytesP[2] = (u8)(value >> 8);
    bytesP[3] = (u8)value;
}

/* Use 32-bit limbs for ARM's long multiply while keeping packed 16-bit
 * digits in the 68K interface. RSA operations use public values. */
enum { rsaWords = PALM_TLS_ARMLET_RSA_MAX_DIGITS / 2 };

static void ReadDigitWords(u32 *words, const volatile u8 *source,
                           u32 used, u32 capacity)
{
    u32 i;
    for (i = 0; i < used / 2; i++)
        words[i] = ReadDigit(source, i * 2) | (ReadDigit(source, i * 2 + 1) << 16);
    if ((used & 1U) != 0) {
        words[i] = ReadDigit(source, i * 2);
        i++;
    }
    for (; i < capacity; i++) words[i] = 0;
}

/* Add multiplier * source to a row of native 32-bit words. Each step
 * fits exactly in 64 bits: (B-1)^2 + 2*(B-1) = B^2-1 for B = 2^32. */
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
#define ADD_PRODUCT_WORD(dst, src) \
    "adds " #dst ", " #dst ", r12\n\t" \
    "adc r12, lr, #0\n\t" \
    "umlal " #dst ", r12, " #src ", r3\n\t"

#define ADD_PRODUCT_FOUR \
    "ldmia r0, {r4-r7}\n\t" \
    "ldmia r1!, {r8-r11}\n\t" \
    ADD_PRODUCT_WORD(r4, r8) \
    ADD_PRODUCT_WORD(r5, r9) \
    ADD_PRODUCT_WORD(r6, r10) \
    ADD_PRODUCT_WORD(r7, r11) \
    "stmia r0!, {r4-r7}\n\t"

__attribute__((naked, noinline))
static u32 AddProduct(u32 *row, const u32 *source, u32 count, u32 multiplier)
{
    /* r12 holds the incoming carry. Start UMLAL with the sum of that
     * carry and the existing word, including its overflow bit. */
    __asm__ volatile(
        "push {r4-r11, lr}\n\t"
        "mov lr, #0\n\t"
        "mov r12, #0\n\t"
        /* There is no carry into the first word. Use the zero high
         * half directly and handle rows below four words in the tail. */
        "subs r2, r2, #4\n\t"
        "blo 5f\n\t"
        "ldmia r0, {r4-r7}\n\t"
        "ldmia r1!, {r8-r11}\n\t"
        "umlal r4, r12, r8, r3\n\t"
        ADD_PRODUCT_WORD(r5, r9)
        ADD_PRODUCT_WORD(r6, r10)
        ADD_PRODUCT_WORD(r7, r11)
        "stmia r0!, {r4-r7}\n\t"
        /* Enter the 16-word loop partway through for 4, 8 or 12
         * leading words after the first group.
         * Subtracting 16 preserves the final two remainder bits. */
        "ands r4, r2, #12\n\t"
        "beq 4f\n\t"
        "cmp r4, #8\n\t"
        "blo 3f\n\t"
        "bhi 1f\n\t"
        "b 2f\n\t"
        "0:\n\t"
        ADD_PRODUCT_FOUR
        "1:\n\t"
        ADD_PRODUCT_FOUR
        "2:\n\t"
        ADD_PRODUCT_FOUR
        "3:\n\t"
        ADD_PRODUCT_FOUR
        "4: subs r2, r2, #16\n\t"
        "bhs 0b\n\t"
        "5: ands r2, r2, #3\n\t"
        "beq 7f\n\t"
        "6:\n\t"
        "ldr r4, [r0]\n\t"
        "ldr r8, [r1], #4\n\t"
        ADD_PRODUCT_WORD(r4, r8)
        "str r4, [r0], #4\n\t"
        "subs r2, r2, #1\n\t"
        "bne 6b\n\t"
        "7:\n\t"
        "mov r0, r12\n\t"
        "pop {r4-r11, lr}\n\t"
        "bx lr\n\t"
    );
}
#undef ADD_PRODUCT_FOUR
#undef ADD_PRODUCT_WORD
#else
static u32 AddProduct(u32 *row, const u32 *source, u32 count, u32 multiplier)
{
    u32 carry = 0;
    for (u32 j = 0; j < count; j++) {
        u64 value = (u64)multiplier * source[j] + row[j] + carry;
        row[j] = (u32)value;
        carry = (u32)(value >> 32);
    }
    return carry;
}
#endif

static u32 WriteRsaLimbs(volatile u8 *destination, const u32 *words, u32 used)
{
    while (used != 0 && words[used - 1] == 0) used--;
    for (u32 i = 0; i + 1 < used; i++) {
        WriteDigit(destination, i * 2, words[i]);
        WriteDigit(destination, i * 2 + 1, words[i] >> 16);
    }
    if (used == 0) return 0;
    u32 last = words[used - 1];
    WriteDigit(destination, (used - 1) * 2, last);
    if (last >> 16) {
        WriteDigit(destination, (used - 1) * 2 + 1, last >> 16);
        return used * 2;
    }
    return used * 2 - 1;
}

/* Volatile stores keep the wipe in optimized builds. ARM request fields
 * can start at any byte. Reach a word boundary without crossing the end,
 * then clear the common 32- and 64-byte buffers with grouped stores. */
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
__attribute__((naked, noinline))
static void ClearSecret(volatile void *pointerP, u32 length)
{
    __asm__ volatile(
        "mov r2, #0\n\t"
        "mov r3, #0\n\t"
        "1: tst r0, #3\n\t"
        "beq 2f\n\t"
        "subs r1, r1, #1\n\t"
        "bxlo lr\n\t"
        "strb r2, [r0], #1\n\t"
        "b 1b\n\t"

        "2: mov r12, #0\n\t"
        "3: subs r1, r1, #32\n\t"
        "blo 4f\n\t"
        "stmia r0!, {r2, r3, r12}\n\t"
        "stmia r0!, {r2, r3, r12}\n\t"
        "stmia r0!, {r2, r3}\n\t"
        "bne 3b\n\t"
        "bx lr\n\t"

        /* The low five bits still encode the remainder. Shift the
         * 16- and 8-byte bits into C and N, then the 4- and 2-byte
         * bits. Z after the first shift means no bytes below 16. */
        "4: movs r1, r1, lsl #28\n\t"
        "stmiacs r0!, {r2, r3}\n\t"
        "stmiacs r0!, {r2, r3}\n\t"
        "bxeq lr\n\t"
        "stmiami r0!, {r2, r3}\n\t"
        "movs r1, r1, lsl #2\n\t"
        "strcs r2, [r0], #4\n\t"
        "strhmi r2, [r0], #2\n\t"
        "movs r1, r1, lsl #1\n\t"
        "strbmi r2, [r0]\n\t"
        "bx lr\n\t"
    );
}
#else
static void ClearSecret(volatile void *pointerP, u32 length)
{
    volatile u8 *bytesP = (volatile u8 *)pointerP;
    while (length != 0) {
        *bytesP++ = 0;
        length--;
    }
}
#endif

/* Pack both inputs once. Each multiplier word occupies the future carry
 * slot just beyond its row, so that slot can be reused as soon as the
 * word is consumed. Using the shorter multiplier minimizes row calls. */
static u32 MultiplyDigits32(const volatile u8 *left, u32 leftUsed,
                            const volatile u8 *right, u32 rightUsed,
                            volatile u8 *output, u32 fullWidth)
{
    u32 used = leftUsed + rightUsed;
    if (!leftUsed || !rightUsed) {
        if (fullWidth) ClearSecret(output, used * 2U);
        return 0;
    }
    if (leftUsed > rightUsed) {
        const volatile u8 *tmp = left;
        u32 tmpUsed = leftUsed;
        left = right;
        leftUsed = rightUsed;
        right = tmp;
        rightUsed = tmpUsed;
    }
    u32 rows = (leftUsed + 1U) / 2U;
    u32 width = (rightUsed + 1U) / 2U;
    /* Both counts are checked before entry. Generic requests have at
     * most 132 product words plus 128 source words. Public RSA requests
     * have up to 256 plus 128. Neither workspace can be empty here. */
    u32 work[rows + 2U * width];
    if (width == 1U) {
        u32 a = ReadDigit(left, 0), b = ReadDigit(right, 0);
        if (leftUsed == 2U) a |= ReadDigit(left, 1) << 16;
        if (rightUsed == 2U) b |= ReadDigit(right, 1) << 16;
        u64 product = (u64)a * b;
        work[0] = (u32)product;
        work[1] = (u32)(product >> 32);
    } else {
        u32 *source = work + rows + width;
        ReadDigitWords(work + width, left, leftUsed, rows);
        ReadDigitWords(source, right, rightUsed, width);
        for (u32 i = 0; i < width; i++) work[i] = 0;
        for (u32 i = 0; i < rows; i++)
            work[i + width] = AddProduct(work + i, source, width, work[i + width]);
    }

    /* The pointer-based public operations write only significant digits.
     * The inline request requires zero padding to the full product length. */
    if (!fullWidth) return WriteRsaLimbs(output, work, rows + width);
    for (u32 i = 0; i < used / 2U; i++) {
        WriteDigit(output, i * 2U, work[i]);
        WriteDigit(output, i * 2U + 1U, work[i] >> 16);
    }
    if (used & 1U) WriteDigit(output, used - 1U, work[used / 2U]);
    ClearSecret(work, sizeof(work));
    while (used && ReadDigit(output, used - 1U) == 0) used--;
    return used;
}

#ifdef PALM_ARMLET_HOST_TEST
#define RSA_SCOPE
#else
#define RSA_SCOPE static
#endif

RSA_SCOPE u32 PalmTlsArmletRsaMultiply(const volatile u8 *left, u32 leftUsed,
    const volatile u8 *right, u32 rightUsed, volatile u8 *output)
{
    if (!left || !right || !output ||
        leftUsed > 2 * rsaWords || rightUsed > 2 * rsaWords)
        return PALM_TLS_ARMLET_ERROR;
    return MultiplyDigits32(left, leftUsed, right, rightUsed, output, 0U);
}

static u32 RsaAtLeast(const u32 *a, const u32 *b, u32 words)
{
    while (words && a[words - 1] == b[words - 1]) words--;
    return !words || a[words - 1] > b[words - 1];
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* All callers use widths of 12, 64, 96 or 128 words. Test the loop
 * counter with an unshifted TEQ so the last borrow feeds the next
 * group of four words. Return one on underflow. */
__attribute__((naked, noinline))
static u32 RsaSubtract(u32 *a, const u32 *m, u32 words)
{
    __asm__ volatile(
        "push {r4-r9}\n\t"
        "cmp r2, #0\n\t"
        "1:\n\t"
        "ldmia r0, {r3-r6}\n\t"
        "ldmia r1!, {r7-r9, r12}\n\t"
        "sbcs r3, r3, r7\n\t"
        "sbcs r4, r4, r8\n\t"
        "sbcs r5, r5, r9\n\t"
        "sbcs r6, r6, r12\n\t"
        "stmia r0!, {r3-r6}\n\t"
        "sub r2, r2, #4\n\t"
        "teq r2, #0\n\t"
        "bne 1b\n\t"
        "sbc r0, r2, r2\n\t"
        "rsb r0, r0, #0\n\t"
        "pop {r4-r9}\n\t"
        "bx lr\n\t"
    );
}
#else
static u32 RsaSubtract(u32 *a, const u32 *m, u32 words)
{
    u32 borrow = 0;
    for (u32 i = 0; i < words; i++) {
        u64 difference = (u64)a[i] - m[i] - borrow;
        a[i] = (u32)difference;
        borrow = (u32)(difference >> 63);
    }
    return borrow;
}
#endif

static u32 RsaInverse(u32 low)
{
    /* Newton iteration gives -low^-1 mod 2^32 for odd low. */
    u32 inverse = 1;
    for (u32 i = 0; i < 5; i++) inverse *= 2U - low * inverse;
    return 0U - inverse;
}

/* Public inputs only. Given c < m*R, leave c/R mod m in the high
 * half. The next row stops just before the next high word, so defer
 * its overflow bit until that word is updated. Each sum is at most
 * (B-1) + (B-1) + 1 = 2*B-1, and the final quotient is below 2*m. */
static u32 RsaReduceWords(u32 *c, const u32 *m, u32 words, u32 inverse)
{
    u32 *result = c + words;
    u32 high = 0;
    for (u32 i = 0; i < words; i++) {
        u32 multiple = c[i] * inverse;
        u32 carry = AddProduct(c + i, m, words, multiple);
        u64 sum = (u64)result[i] + carry + high;
        result[i] = (u32)sum;
        high = (u32)(sum >> 32);
    }
    if (high || RsaAtLeast(result, m, words))
        return high == RsaSubtract(result, m, words);
    return 1;
}

RSA_SCOPE u32 PalmTlsArmletRsaReduce(const volatile u8 *value, u32 valueUsed,
    const volatile u8 *modulus, u32 modulusUsed, volatile u8 *output)
{
    if (!value || !modulus || !output || valueUsed > 2 * modulusUsed ||
        (modulusUsed != 24 && modulusUsed != 128 && modulusUsed != 256))
        return PALM_TLS_ARMLET_ERROR;
    u32 words = modulusUsed / 2;
    u32 m[words], c[2 * words];
    ReadDigitWords(m, modulus, modulusUsed, words);
    ReadDigitWords(c, value, valueUsed, 2 * words);
    if ((m[0] & 1U) == 0 || m[words - 1] < 0x80000000U ||
        RsaAtLeast(c + words, m, words) ||
        !RsaReduceWords(c, m, words, RsaInverse(m[0])))
        return PALM_TLS_ARMLET_ERROR;
    return WriteRsaLimbs(output, c + words, words);
}

/* Accumulate v[i]*v[j] only for i < j. The low half starts at zero and
 * each row initializes the next high word with its carry. */
static void RsaSquareWords(u32 *product, const u32 *v, u32 words)
{
    for (u32 i = 0; i + 1 < words; i++)
        product[words + i] = AddProduct(product + 2 * i + 1, v + i + 1,
                                        words - i - 1, v[i]);
    product[2 * words - 1] = 0;

    /* Merge in pairs of words. Doubling the cross terms and adding the
     * diagonal square can each carry one bit, so the next carry is 0..2.
     * Even (2^32 - 1)^2 + 2 fits in the 64-bit square below. */
    u32 carry = 0;
    for (u32 i = 0; i < words; i++) {
        u64 square = (u64)v[i] * v[i] + carry;
        u64 cross = ((u64)product[2 * i + 1] << 32) | product[2 * i];
        u64 sum = 2 * cross + square;
        product[2 * i] = (u32)sum;
        product[2 * i + 1] = (u32)(sum >> 32);
        carry = (u32)(cross >> 63) + (sum < square);
    }
}

/* Both operands are below m. The accumulator can also be the multiplier.
 * The low half of product is zero on entry and on success. */
static u32 RsaMontgomeryMultiply(u32 *v, const u32 *b, const u32 *m,
                                 u32 words, u32 inverse, u32 *product)
{
    if (v == b) {
        RsaSquareWords(product, v, words);
    } else {
        for (u32 i = 0; i < words; i++)
            product[i + words] = AddProduct(product + i, b, words, v[i]);
    }
    if (!RsaReduceWords(product, m, words, inverse)) return 0;
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    /* The exponentiation widths are all multiples of 16 words. */
    const u32 *from = product + words;
    __asm__ volatile(
        "1:\n\t"
        ".rept 4\n\t"
        "ldmia %[from]!, {r4-r7}\n\t"
        "stmia %[to]!, {r4-r7}\n\t"
        ".endr\n\t"
        "subs %[left], %[left], #16\n\t"
        "bne 1b\n\t"
        : [from] "+&r"(from), [to] "+&r"(v), [left] "+&r"(words)
        :
        : "r4", "r5", "r6", "r7", "memory", "cc");
#else
    for (u32 i = 0; i < words; i++) v[i] = product[i + words];
#endif
    return 1;
}

/* B = 2^32. Round the normalized modulus up to its first two words,
 * D = ceil(m/B^(words-2)). The low word of m is odd, so always round up.
 * Return floor(B^3/D) - B. D is in (B^2/2, B^2], so the leading quotient
 * digit is 1. Divide the remaining (B^2-D)*B without a division helper. */
static u32 RsaReciprocal(const u32 *m, u32 words)
{
    u64 divisor = (((u64)m[words - 1] << 32) | m[words - 2]) + 1;
    if (!divisor) return 0; /* D = B^2. */
    u64 remainder = 0 - divisor;
    u32 quotient = 0;
    for (u32 i = 0; i < 32; i++) {
        u32 high = (u32)(remainder >> 63);
        remainder <<= 1;
        quotient <<= 1;
        if (high || remainder >= divisor) {
            remainder -= divisor;
            quotient |= 1U;
        }
    }
    return quotient;
}

/* Public RSA inputs only. Compute base*R mod m, R = B^words, in the
 * existing product buffer. Each step shifts the reduced residue x by
 * one word and subtracts a multiple of m. The window moves toward the
 * start of the buffer, so a shift writes just one new low word. */
RSA_SCOPE void PalmTlsArmletRsaToMontgomery(u32 *v, const u32 *base,
    const u32 *m, u32 words, u32 *product)
{
    u32 reciprocal = RsaReciprocal(m, words);
    u32 *x = product + words;
    for (u32 i = 0; i < words; i++) {
        x[i] = base[i];
        v[i] = 0;
    }
    RsaSubtract(v, m, words); /* v = R - m */
    for (u32 i = 0; i < words; i++) {
        /* Let T = z*B+y = floor(x/B^(words-2)), U = m/B^(words-2).
         * Estimate B*x/m from below by T*floor(B^3/D)/B^2. Truncating
         * x, rounding U up and rounding the reciprocal down lose less
         * than B/U + B*T/(U*D) + T/B^2 < 4/B + 1 in total. Thus q is
         * at most two low. The sum in the high product fits in 64 bits. */
        u32 z = x[words - 1], y = x[words - 2];
        u64 middle = (u64)z * reciprocal + y + (((u64)y * reciprocal) >> 32);
        u32 q = z + (u32)(middle >> 32);
        *--x = 0;
        /* B*x - q*m = B*x + q*(R-m) - q*R. */
        u32 high = z + AddProduct(x, v, words, q) - q;
        while (high || RsaAtLeast(x, m, words))
            high -= RsaSubtract(x, m, words);
    }
    /* x now points at the start of product. Zero its low half once
     * for the first square. Every successful reduction cancels those
     * words again and the next product overwrites the upper half. */
    for (u32 i = 0; i < words; i++) {
        v[i] = x[i];
        x[i] = 0;
    }
}

/* Variable-time RSA verification, never for private exponents. */
static __attribute__((noinline)) u32 RsaPublic65537(const volatile u8 *left,
    const volatile u8 *right, volatile u8 *output, u32 words, u32 reserved)
{
    if (reserved || (words != 64 && words != 96 && words != 128))
        return PALM_TLS_ARMLET_ERROR;
    u32 m[words], base[words], v[words], product[2 * words];
    ReadDigitWords(m, right, 2 * words, words);
    ReadDigitWords(base, left, 2 * words, words);
    if (!(m[0] & 1U) || m[words - 1] < 0x80000000U ||
        RsaAtLeast(base, m, words))
        return PALM_TLS_ARMLET_ERROR;
    u32 inverse = RsaInverse(m[0]);

    /* Convert x to xR, square to x^65536 R, then multiply by ordinary
     * x to supply the last factor and leave Montgomery form in one step. */
    PalmTlsArmletRsaToMontgomery(v, base, m, words, product);
    for (u32 i = 0; i < 16; i++)
        if (!RsaMontgomeryMultiply(v, v, m, words, inverse, product))
            return PALM_TLS_ARMLET_ERROR;
    if (!RsaMontgomeryMultiply(v, base, m, words, inverse, product))
        return PALM_TLS_ARMLET_ERROR;
    return WriteRsaLimbs(output, v, words);
}

static __inline__ u32 RotateRight(u32 value, u32 count)
{
    return (value >> count) | (value << (32U - count));
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* The circular schedule starts at sp. Alternate r1 and r2 so the last
 * two words stay live. Starting at round 16, r0 carries W[t-16] from
 * the previous round's W[t-15] load. This leaves just two loads per
 * expansion, for W[t-15] and W[t-7]. */
#define SHA256_SLOT(i) "[sp, #(((" #i ") & 15) * 4)]"
#define SHA256_LOAD(i, w, tmp) \
    "ldr " #w ", " SHA256_SLOT(i) "\n\t" \
    "ldr " #tmp ", [r12], #4\n\t"
#define SHA256_EXPAND(i, w, tmp) \
    "mov " #tmp ", " #w ", ror #17\n\t" \
    "eor " #tmp ", " #tmp ", " #w ", ror #19\n\t" \
    "eor " #tmp ", " #tmp ", " #w ", lsr #10\n\t" \
    "add " #w ", r0, " #tmp "\n\t" \
    "ldr " #tmp ", " SHA256_SLOT(i + 9) "\n\t" \
    "ldr r0, " SHA256_SLOT(i + 1) "\n\t" \
    "add " #w ", " #w ", " #tmp "\n\t" \
    "mov " #tmp ", r0, ror #7\n\t" \
    "eor " #tmp ", " #tmp ", r0, ror #18\n\t" \
    "eor " #tmp ", " #tmp ", r0, lsr #3\n\t" \
    "add " #w ", " #w ", " #tmp "\n\t" \
    "ldr " #tmp ", [r12], #4\n\t" \
    "str " #w ", " SHA256_SLOT(i) "\n\t"

/* Rotate the register names each round. Factor the last rotation of
 * each big sigma into its ADD. For Maj = b ^ ((b ^ c) & (a ^ b)),
 * this round's a ^ b is the next round's b ^ c. Use the same scratch
 * register for K, Ch = g ^ (e & (f ^ g)) and the big sigmas. */
#define SHA256_ROUND(word, i, a, b, c, d, e, f, g, h, prev, next, w) \
    word(i, w, next) \
    "add " #h ", " #h ", " #w "\n\t" \
    "add " #h ", " #h ", " #next "\n\t" \
    "eor " #next ", " #e ", " #e ", ror #5\n\t" \
    "eor " #next ", " #next ", " #e ", ror #19\n\t" \
    "add " #h ", " #h ", " #next ", ror #6\n\t" \
    "eor " #next ", " #f ", " #g "\n\t" \
    "and " #next ", " #next ", " #e "\n\t" \
    "eor " #next ", " #next ", " #g "\n\t" \
    "add " #h ", " #h ", " #next "\n\t" \
    "eor " #next ", " #a ", " #a ", ror #11\n\t" \
    "eor " #next ", " #next ", " #a ", ror #20\n\t" \
    "add " #d ", " #d ", " #h "\n\t" \
    "add " #h ", " #h ", " #next ", ror #2\n\t" \
    "eor " #next ", " #a ", " #b "\n\t" \
    "and " #prev ", " #prev ", " #next "\n\t" \
    "eor " #prev ", " #prev ", " #b "\n\t" \
    "add " #h ", " #h ", " #prev "\n\t"
#define SHA256_EIGHT(word, i, first) \
    SHA256_ROUND(word, i+0, r4, r5, r6, r7, r8, r9, r10,r11, lr,r3,first) \
    SHA256_ROUND(word, i+1, r11,r4, r5, r6, r7, r8, r9, r10, r3,lr,r2) \
    SHA256_ROUND(word, i+2, r10,r11,r4, r5, r6, r7, r8, r9,  lr,r3,r1) \
    SHA256_ROUND(word, i+3, r9, r10,r11,r4, r5, r6, r7, r8,  r3,lr,r2) \
    SHA256_ROUND(word, i+4, r8, r9, r10,r11,r4, r5, r6, r7,  lr,r3,r1) \
    SHA256_ROUND(word, i+5, r7, r8, r9, r10,r11,r4, r5, r6,  r3,lr,r2) \
    SHA256_ROUND(word, i+6, r6, r7, r8, r9, r10,r11,r4, r5,  lr,r3,r1) \
    SHA256_ROUND(word, i+7, r5, r6, r7, r8, r9, r10,r11,r4,  r3,lr,r2)

/* ARMv4T byte reversal, using one scratch register. */
#define SHA256_REVERSE(regs, tmp) \
    ".irp reg, " regs "\n\t" \
    "eor " #tmp ", \\reg, \\reg, ror #16\n\t" \
    "bic " #tmp ", " #tmp ", #0x00ff0000\n\t" \
    "mov \\reg, \\reg, ror #8\n\t" \
    "eor \\reg, \\reg, " #tmp ", lsr #8\n\t" \
    ".endr\n\t"

/* r4-r11 hold a-h and r12 walks K. The saved arguments follow the
 * schedule at sp+64. Only the caller's byte input can be unaligned. */
__attribute__((naked, noinline))
static void Sha256BlocksArm(u32 state[8], const volatile u8 *blockP,
                            u32 blockCount, const u32 *constants)
{
    __asm__ volatile(
        "push {r0-r12, lr}\n\t"
        "sub sp, sp, #64\n\t"
        "1:\n\t"
        "mov r2, sp\n\t"
        "tst r1, #3\n\t"
        "bne 2f\n\t"
        /* Reverse each little-endian word without ARMv6 REV. */
        ".rept 2\n\t"
        "ldmia r1!, {r4-r11}\n\t"
        SHA256_REVERSE("r4,r5,r6,r7,r8,r9,r10,r11", r0)
        "stmia r2!, {r4-r11}\n\t"
        ".endr\n\t"
        "b 4f\n\t"
        "2:\n\t"
        "add r3, r1, #64\n\t"
        "3:\n\t"
        ".rept 4\n\t"
        "ldrb r5, [r1, #1]\n\t"
        "ldrb r6, [r1, #2]\n\t"
        "ldrb r7, [r1, #3]\n\t"
        "ldrb r4, [r1], #4\n\t"
        "orr r7, r7, r6, lsl #8\n\t"
        "orr r5, r5, r4, lsl #8\n\t"
        "orr r7, r7, r5, lsl #16\n\t"
        "str r7, [r2], #4\n\t"
        ".endr\n\t"
        "cmp r1, r3\n\t"
        "bne 3b\n\t"
        "4:\n\t"
        "str r1, [sp, #68]\n\t"
        "ldr r0, [sp, #64]\n\t"
        "ldr r12, [sp, #76]\n\t"
        "ldmia r0, {r4-r11}\n\t"
        "eor lr, r5, r6\n\t"
        /* Keep W[0] in r0 and W[14]:W[15] in r1:r2 for expansion. */
        SHA256_EIGHT(SHA256_LOAD, 0, r0)
        SHA256_EIGHT(SHA256_LOAD, 8, r1)
        /* Three passes over the ring consume K[16..63]. */
        "5:\n\t"
        SHA256_EIGHT(SHA256_EXPAND, 0, r1)
        SHA256_EIGHT(SHA256_EXPAND, 8, r1)
        "ldr r3, [sp, #76]\n\t"
        "add r3, r3, #256\n\t"
        "cmp r12, r3\n\t"
        "bne 5b\n\t"
        "ldr r12, [sp, #64]\n\t"
        "ldmia r12, {r0-r3}\n\t"
        "add r4, r4, r0\n\t"
        "add r5, r5, r1\n\t"
        "add r6, r6, r2\n\t"
        "add r7, r7, r3\n\t"
        "stmia r12!, {r4-r7}\n\t"
        "ldmia r12, {r0-r3}\n\t"
        "add r8, r8, r0\n\t"
        "add r9, r9, r1\n\t"
        "add r10, r10, r2\n\t"
        "add r11, r11, r3\n\t"
        "stmia r12, {r8-r11}\n\t"
        "ldr r0, [sp, #72]\n\t"
        "ldr r1, [sp, #68]\n\t"
        "subs r0, r0, #1\n\t"
        "str r0, [sp, #72]\n\t"
        "bne 1b\n\t"
        /* Wipe all 16 schedule words before restoring the registers. */
        "mov r0, #0\n\t"
        "mov r1, #0\n\t"
        "mov r2, #0\n\t"
        "mov r3, #0\n\t"
        ".rept 4\n\t"
        "stmia sp!, {r0-r3}\n\t"
        ".endr\n\t"
        "pop {r0-r12, lr}\n\t"
        "bx lr\n\t"
    );
}
#undef SHA256_EIGHT
#undef SHA256_ROUND
#undef SHA256_EXPAND
#undef SHA256_LOAD
#undef SHA256_SLOT
#endif

static __attribute__((noinline))
void Sha256Blocks(u32 state[8], const volatile u8 *blockP, u32 blockCount)
{
    static const u32 constants[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    Sha256BlocksArm(state, blockP, blockCount, constants);
#else
    u32 words[16];
    u32 block;
    u32 round;
    for (block = 0; block < blockCount; block++) {
        u32 a, b, c, d, e, f, g, h;
        for (round = 0; round < 16; round++)
            words[round] = ReadBigEndian32(blockP + block * 64U + round * 4U);
        a = state[0]; b = state[1]; c = state[2]; d = state[3];
        e = state[4]; f = state[5]; g = state[6]; h = state[7];
        /* Unroll all 64 rounds. Constant round indices remove the message
         * schedule's circular-buffer masks and the round-16 branch. */
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (round = 0; round < 64; round++) {
            u32 word;
            u32 sum0, sum1, choice, majority, t1, t2;
            if (round < 16) word = words[round];
            else {
                u32 x = words[(round - 15U) & 15U];
                u32 y = words[(round - 2U) & 15U];
                u32 small0 = RotateRight(x, 7) ^ RotateRight(x, 18) ^
                             (x >> 3);
                u32 small1 = RotateRight(y, 17) ^ RotateRight(y, 19) ^
                             (y >> 10);
                word = words[round & 15U] + small0 +
                       words[(round - 7U) & 15U] + small1;
                words[round & 15U] = word;
            }
            sum1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^
                   RotateRight(e, 25);
            choice = (e & f) ^ ((~e) & g);
            t1 = h + sum1 + choice + constants[round] + word;
            sum0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^
                   RotateRight(a, 22);
            majority = (a & b) ^ (a & c) ^ (b & c);
            t2 = sum0 + majority;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }
    ClearSecret(words, sizeof(words));
#endif
}

/* Swap all eight words of an aligned SHA-256 state in a single
 * load/store pair. This is symmetric for import and export. */
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
static __attribute__((noinline)) void Sha256SwapState(volatile void *out,
                                                       const volatile void *in)
{
    __asm__ volatile(
        "ldmia %1, {r2-r9}\n\t"
        SHA256_REVERSE("r2,r3,r4,r5,r6,r7,r8,r9", r12)
        "stmia %0, {r2-r9}\n\t"
        :
        : "r"(out), "r"(in)
        : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r12", "memory");
}
#undef SHA256_REVERSE
#endif

static void Sha256WriteState(volatile u8 *outputP, const u32 state[8])
{
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    if (ARMLET_ALIGNED(outputP)) {
        Sha256SwapState(outputP, state);
        return;
    }
#endif
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 i = 0; i < 8U; i++)
        WriteBigEndian32(outputP + i * 4U, state[i]);
}

static u32 Sha256Transform(const volatile u8 *stateP, const volatile u8 *blockP,
                           volatile u8 *outputP, u32 blockCount)
{
    u32 state[8];
    if (blockCount == 0U || blockCount > PALM_TLS_ARMLET_SHA256_MAX_BLOCKS)
        return PALM_TLS_ARMLET_ERROR;
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    if (ARMLET_ALIGNED(stateP))
        Sha256SwapState(state, stateP);
    else
#endif
    {
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (u32 i = 0; i < 8U; i++)
            state[i] = ReadBigEndian32(stateP + i * 4U);
    }
    Sha256Blocks(state, blockP, blockCount);
    Sha256WriteState(outputP, state);
    ClearSecret(state, sizeof(state));
    return PALM_TLS_ARMLET_SUCCESS;
}

static void Sha256Init(u32 state[8])
{
    static const u32 iv[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 i = 0; i < 8U; i++)
        state[i] = iv[i];
}

/* Both short HMAC paths start with a full key pad, followed by the
 * message and SHA-2 padding. The supported bit lengths fit in 32 bits. */
static __inline__ __attribute__((always_inline))
void HmacPrepareInner(u32 *blockWords, u32 blockSize, u32 innerSize,
                      const volatile u8 *keyP, u32 keyLength,
                      const volatile u8 *messageP, u32 length)
{
    u8 *blocks = (u8 *)blockWords;
    /* Both request fields share the same alignment. Copy complete words
     * when possible, leaving the tails and unaligned inputs to byte loads. */
    u32 keyBytes = 0, messageBytes = 0;
    if (ARMLET_ALIGNED(keyP) && ARMLET_ALIGNED(messageP)) {
        const volatile AliasU32 *key = (const volatile AliasU32 *)keyP;
        const volatile AliasU32 *message = (const volatile AliasU32 *)messageP;
        keyBytes = keyLength & ~3U;
        messageBytes = length & ~3U;
        for (u32 i = 0; i < keyBytes / 4U; i++)
            blockWords[i] = key[i] ^ 0x36363636U;
        for (u32 i = 0; i < messageBytes / 4U; i++)
            blockWords[blockSize / 4U + i] = message[i];
    }
    for (u32 i = keyBytes / 4U; i < blockSize / 4U; i++)
        blockWords[i] = 0x36363636U;
    for (u32 i = keyBytes; i < keyLength; i++)
        blocks[i] ^= keyP[i];
    /* Clear from the word containing the padding bit. Any message
     * bytes sharing that word are copied by the byte loop below. */
    for (u32 i = blockSize / 4U + length / 4U; i < innerSize / 4U - 1U; i++)
        blockWords[i] = 0;
    for (u32 i = messageBytes; i < length; i++)
        blocks[blockSize + i] = messageP[i];
    blocks[blockSize + length] = 0x80U;
    WriteBigEndian32(blocks + innerSize - 4U, (blockSize + length) * 8U);
}

/* Convert a complete 64- or 128-byte ipad to opad in place. */
static __attribute__((noinline)) void HmacOuterPad(u32 *words, u32 count)
{
    const u32 mask = 0x36363636U ^ 0x5c5c5c5cU;
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    __asm__ volatile(
        "1: ldmia %0, {r2-r9}\n\t"
        ".irp reg, r2,r3,r4,r5,r6,r7,r8,r9\n\t"
        "eor \\reg, \\reg, %2\n\t"
        ".endr\n\t"
        "subs %1, %1, #8\n\t"
        "stmia %0!, {r2-r9}\n\t"
        "bne 1b\n\t"
        : "+&r"(words), "+&r"(count)
        : "r"(mask)
        : "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "cc", "memory");
#else
    for (u32 i = 0; i < count; i++)
        words[i] ^= mask;
#endif
}

/* Keep each HMAC workspace out of the shared ARMlet dispatch frame. */
static __attribute__((noinline))
u32 HmacSha256(const volatile u8 *keyP, u32 keyLength,
               const volatile u8 *messageP, u32 length,
               volatile u8 *outputP)
{
    u32 state[8], blockWords[48];
    u8 *blocks = (u8 *)blockWords;
    if (keyLength > PALM_TLS_ARMLET_HMAC_KEY_MAX ||
        length > PALM_TLS_ARMLET_HMAC_MESSAGE_MAX)
        return PALM_TLS_ARMLET_ERROR;

    u32 innerSize = length <= 55U ? 128U : 192U;
    HmacPrepareInner(blockWords, 64U, innerSize, keyP, keyLength, messageP, length);
    Sha256Init(state);
    Sha256Blocks(state, blocks, innerSize / 64U);

    /* Reuse the pad and write the inner digest as the outer message. */
    HmacOuterPad(blockWords, 16U);
    Sha256WriteState(blocks + 64U, state);
    Sha256Init(state);
    ClearSecret(blockWords + 24U, 7U * sizeof(u32));
    blocks[96] = 0x80U;
    WriteBigEndian32(blocks + 124U, 96U * 8U);
    Sha256Blocks(state, blocks, 2);
    Sha256WriteState(outputP, state);
    ClearSecret(state, sizeof(state));
    ClearSecret(blockWords, sizeof(blockWords));
    return PALM_TLS_ARMLET_SUCCESS;
}

static const u8 kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static u32 AesSubWord(u32 word)
{
    return ((u32)kAesSbox[word >> 24] << 24) |
        ((u32)kAesSbox[(word >> 16) & 255U] << 16) |
        ((u32)kAesSbox[(word >> 8) & 255U] << 8) |
        kAesSbox[word & 255U];
}

static u64 ReadBigEndian64(const volatile u8 *bytesP)
{
    return ((u64)ReadBigEndian32(bytesP) << 32) | ReadBigEndian32(bytesP + 4U);
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
#include "sha512_arm.inc"
#else
static __inline__ __attribute__((always_inline))
u64 RotateRight64(u64 value, u32 count)
{
    return (value >> count) | (value << (64U - count));
}

static __inline__ __attribute__((always_inline))
u64 Sha512Schedule(u64 words[16], u32 round)
{
    u32 column = round & 15U;
    u64 x = words[(round - 15U) & 15U];
    u64 y = words[(round - 2U) & 15U];
    u64 small0 = RotateRight64(x, 1U) ^ RotateRight64(x, 8U) ^ (x >> 7U);
    u64 small1 = RotateRight64(y, 19U) ^ RotateRight64(y, 61U) ^ (y >> 6U);
    words[column] += small0 + words[(round - 7U) & 15U] + small1;
    return words[column];
}

/* Rotate the working-word indices across each group of eight rounds.
 * Each round changes only d and h. Message and constant indices are public. */
#define SHA512_ROUND(a, b, c, d, e, f, g, h, i, word) do { \
    u64 s1 = RotateRight64(e, 14U) ^ RotateRight64(e, 18U) ^ \
             RotateRight64(e, 41U); \
    u64 s0 = RotateRight64(a, 28U) ^ RotateRight64(a, 34U) ^ \
             RotateRight64(a, 39U); \
    u64 t1 = h + s1 + (g ^ (e & (f ^ g))) + constants[i] + (word); \
    u64 t2 = s0 + ((a & b) | (c & (a | b))); \
    d += t1; \
    h = t1 + t2; \
} while (0)

#define SHA512_EIGHT_ROUNDS(word) do { \
    SHA512_ROUND(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], \
                 round + 0U, word(round + 0U)); \
    SHA512_ROUND(v[7], v[0], v[1], v[2], v[3], v[4], v[5], v[6], \
                 round + 1U, word(round + 1U)); \
    SHA512_ROUND(v[6], v[7], v[0], v[1], v[2], v[3], v[4], v[5], \
                 round + 2U, word(round + 2U)); \
    SHA512_ROUND(v[5], v[6], v[7], v[0], v[1], v[2], v[3], v[4], \
                 round + 3U, word(round + 3U)); \
    SHA512_ROUND(v[4], v[5], v[6], v[7], v[0], v[1], v[2], v[3], \
                 round + 4U, word(round + 4U)); \
    SHA512_ROUND(v[3], v[4], v[5], v[6], v[7], v[0], v[1], v[2], \
                 round + 5U, word(round + 5U)); \
    SHA512_ROUND(v[2], v[3], v[4], v[5], v[6], v[7], v[0], v[1], \
                 round + 6U, word(round + 6U)); \
    SHA512_ROUND(v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[0], \
                 round + 7U, word(round + 7U)); \
} while (0)
#endif

static void Sha512Blocks(u64 state[8], const volatile u8 *blockP, u32 blockCount)
{
    static const u64 constants[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
        0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
        0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
        0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
        0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
        0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
        0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
        0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
        0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
        0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
        0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
        0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
        0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
        0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
        0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
        0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
        0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
        0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
        0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
        0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
        0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    Sha512BlocksArm(state, blockP, blockCount, constants);
#else
    u64 words[16], v[8];
    u32 round, block;
    for (block = 0; block < blockCount; block++) {
        for (round = 0; round < 16U; round++)
            words[round] = ReadBigEndian64(blockP + block * 128U + round * 8U);
        for (round = 0; round < 8U; round++)
            v[round] = state[round];
#define SHA512_INITIAL(i) words[i]
        for (round = 0; round < 16U; round += 8U)
            SHA512_EIGHT_ROUNDS(SHA512_INITIAL);
#undef SHA512_INITIAL
#define SHA512_EXPANDED(i) Sha512Schedule(words, (i))
        for (; round < 80U; round += 8U)
            SHA512_EIGHT_ROUNDS(SHA512_EXPANDED);
#undef SHA512_EXPANDED
        for (round = 0; round < 8U; round++)
            state[round] += v[round];
    }
    ClearSecret(words, sizeof(words));
    ClearSecret(v, sizeof(v));
#endif
}
#undef SHA512_EIGHT_ROUNDS
#undef SHA512_ROUND

static void Sha512WriteWords(volatile u8 *outputP, const u64 state[8], u32 count)
{
    for (u32 i = 0; i < count; i++) {
        WriteBigEndian32(outputP + i * 8U, (u32)(state[i] >> 32U));
        WriteBigEndian32(outputP + i * 8U + 4U, (u32)state[i]);
    }
}

static u32 Sha512Transform(const volatile u8 *stateP, const volatile u8 *blockP,
                           volatile u8 *outputP, u32 blockCount)
{
    u64 state[8];
    if (blockCount == 0U || blockCount > PALM_TLS_ARMLET_SHA512_MAX_BLOCKS)
        return PALM_TLS_ARMLET_ERROR;
    for (u32 i = 0; i < 8U; i++)
        state[i] = ReadBigEndian64(stateP + i * 8U);
    Sha512Blocks(state, blockP, blockCount);
    Sha512WriteWords(outputP, state, 8U);
    ClearSecret(state, sizeof(state));
    return PALM_TLS_ARMLET_SUCCESS;
}

static void Sha384Init(u64 state[8])
{
    static const u64 iv[8] = {
        0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
        0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
        0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL
    };
    for (u32 i = 0; i < 8U; i++)
        state[i] = iv[i];
}

static __attribute__((noinline))
u32 HmacSha384(const volatile u8 *keyP, u32 keyLength,
               const volatile u8 *messageP, u32 length,
               volatile u8 *outputP)
{
    u64 state[8];
    u32 blockWords[64];
    u8 *blocks = (u8 *)blockWords;
    if (keyLength > PALM_TLS_ARMLET_HMAC_SHA384_KEY_MAX ||
        length > PALM_TLS_ARMLET_HMAC_SHA384_MESSAGE_MAX)
        return PALM_TLS_ARMLET_ERROR;

    HmacPrepareInner(blockWords, 128U, sizeof(blockWords), keyP, keyLength,
                     messageP, length);
    Sha384Init(state);
    Sha512Blocks(state, blocks, 2U);

    /* Switch the first block from ipad to opad. The second block holds
     * the first six state words, the padding bit and a 128-bit length. */
    HmacOuterPad(blockWords, 32U);
    Sha512WriteWords(blocks + 128U, state, 6U);
    ClearSecret(blockWords + 44U, 19U * sizeof(u32));
    blocks[176] = 0x80U;
    WriteBigEndian32(blocks + 252U, 176U * 8U);
    Sha384Init(state);
    Sha512Blocks(state, blocks, 2U);
    Sha512WriteWords(outputP, state, 6U);
    ClearSecret(state, sizeof(state));
    ClearSecret(blockWords, sizeof(blockWords));
    return PALM_TLS_ARMLET_SUCCESS;
}

static void AesExpand(const volatile u8 *keyP, AliasU32 *words,
                      u32 keyLength, u32 rounds)
{
    static const u8 rcon[10] = {1,2,4,8,16,32,64,128,27,54};
    u32 keyWords = keyLength / 4U;
    u32 totalWords = 4U * (rounds + 1U);
    u32 index, roundConstant = 0;
    for (index = 0; index < keyWords; index++)
        words[index] = ReadBigEndian32(keyP + index * 4U);
    /* The ARMlet accepts only AES-128 and AES-256. Expand a complete
     * round key at a time. AES-256 omits RotWord and Rcon on alternate
     * groups, but still applies SubWord to the preceding word. */
    for (index = keyWords; index < totalWords; index += 4) {
        const AliasU32 *previous = words + (index - keyWords);
        u32 temp = words[index - 1U];
        temp = AesSubWord(temp);
        if (keyWords == 4 || (index & 4U) == 0)
            temp = RotateRight(temp, 24) ^ ((u32)rcon[roundConstant++] << 24);
        temp ^= previous[0];
        words[index] = temp;
        temp ^= previous[1];
        words[index + 1] = temp;
        temp ^= previous[2];
        words[index + 2] = temp;
        words[index + 3] = temp ^ previous[3];
    }
}

/* Select the bytes of one AES column after SubBytes and ShiftRows. */
static __inline__ u32 AesSubShiftColumn(u32 s0, u32 s1, u32 s2, u32 s3)
{
    return ((u32)kAesSbox[s0 >> 24] << 24) |
        ((u32)kAesSbox[(s1 >> 16) & 255U] << 16) |
        ((u32)kAesSbox[(s2 >> 8) & 255U] << 8) | kAesSbox[s3 & 255U];
}

/* Apply MixColumns to all four bytes with shifts and XORs. The low bit
 * in each lane of highBits selects the reduction polynomial 0x1b. */
static __inline__ u32 AesMixColumn(u32 word)
{
    u32 next = RotateRight(word, 24);
    u32 pair = word ^ next;
    u32 highBits = (pair >> 7) & 0x01010101U;
    u32 reduction = highBits ^ (highBits << 1);
    u32 doubled = ((pair & 0x7f7f7f7fU) << 1) ^ reduction ^ (reduction << 3);
    return next ^ RotateRight(pair, 16) ^ doubled;
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* Gather one ShiftRows column and post-increment the key pointer.
 * The final round reuses the same byte loads without MixColumns. */
#define AES_GATHER(out, a, b, c, d) \
    "and %[x], %[mask], %[" #b "], lsr #16\n\t" \
    "and %[y], %[mask], %[" #c "], lsr #8\n\t" \
    "ldrb %[" #out "], [%[box], %[" #a "], lsr #24]\n\t" \
    "ldrb %[x], [%[box], %[x]]\n\t" \
    "ldrb %[y], [%[box], %[y]]\n\t" \
    "orr %[" #out "], %[x], %[" #out "], lsl #8\n\t" \
    "and %[x], %[" #d "], #255\n\t" \
    "orr %[" #out "], %[y], %[" #out "], lsl #8\n\t" \
    "ldrb %[x], [%[box], %[x]]\n\t" \
    "ldr %[y], [%[key]], #4\n\t" \
    "orr %[" #out "], %[x], %[" #out "], lsl #8\n\t"

#define AES_FINAL_COLUMN(out, a, b, c, d) \
    AES_GATHER(out, a, b, c, d) \
    "eor %[" #out "], %[" #out "], %[y]\n\t"

/* Alternate state registers across rounds. x holds the adjacent-byte
 * XOR and y becomes the reduction term in AesMixColumn. */
#define AES_COLUMN(out, a, b, c, d) \
    AES_GATHER(out, a, b, c, d) \
    "eor %[x], %[" #out "], %[" #out "], ror #24\n\t" \
    "eor %[" #out "], %[y], %[" #out "], ror #24\n\t" \
    "and %[y], %[ones], %[x], lsr #7\n\t" \
    "eor %[" #out "], %[" #out "], %[x], ror #16\n\t" \
    "bic %[x], %[x], %[ones], lsl #7\n\t" \
    "add %[y], %[y], %[y], lsl #1\n\t" \
    "eor %[" #out "], %[" #out "], %[x], lsl #1\n\t" \
    "eor %[" #out "], %[" #out "], %[y]\n\t" \
    "eor %[" #out "], %[" #out "], %[y], lsl #3\n\t"
#else
static __inline__ void AesFinalRound(u32 s0, u32 s1, u32 s2, u32 s3,
                                     u32 k0, u32 k1, u32 k2, u32 k3,
                                     u8 *outputP)
{
    WriteBigEndian32(outputP, AesSubShiftColumn(s0, s1, s2, s3) ^ k0);
    WriteBigEndian32(outputP + 4, AesSubShiftColumn(s1, s2, s3, s0) ^ k1);
    WriteBigEndian32(outputP + 8, AesSubShiftColumn(s2, s3, s0, s1) ^ k2);
    WriteBigEndian32(outputP + 12, AesSubShiftColumn(s3, s0, s1, s2) ^ k3);
}
#endif

/* The inputs already include the first AddRoundKey. Use word loads from
 * the aligned schedule for each subsequent round. */
static void AesRounds(const AliasU32 *keys, u32 s0, u32 s1, u32 s2, u32 s3,
                      u8 *outputP, u32 rounds)
{
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    u32 t0, t1, t2, t3, scratch0, scratch1;
    /* Only the low 24 bits of the mask can contribute after the right
     * shifts. Keep the remaining round count in the free top byte.
     * All supported AES variants have an odd number of mixed rounds. */
    u32 mask = 255U | ((rounds - 2U) << 24);
    keys += 4;
    __asm__(
        "b 2f\n\t"
        "1:\n\t"
        AES_COLUMN(s0, t0, t1, t2, t3)
        AES_COLUMN(s1, t1, t2, t3, t0)
        AES_COLUMN(s2, t2, t3, t0, t1)
        AES_COLUMN(s3, t3, t0, t1, t2)
        "2:\n\t"
        AES_COLUMN(t0, s0, s1, s2, s3)
        AES_COLUMN(t1, s1, s2, s3, s0)
        AES_COLUMN(t2, s2, s3, s0, s1)
        AES_COLUMN(t3, s3, s0, s1, s2)
        "subs %[mask], %[mask], #0x02000000\n\t"
        "bpl 1b\n\t"
        AES_FINAL_COLUMN(s0, t0, t1, t2, t3)
        AES_FINAL_COLUMN(s1, t1, t2, t3, t0)
        AES_FINAL_COLUMN(s2, t2, t3, t0, t1)
        AES_FINAL_COLUMN(s3, t3, t0, t1, t2)
        : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3),
          [x] "=&r"(scratch0), [y] "=&r"(scratch1), [mask] "+&r"(mask),
          [s0] "+&r"(s0), [s1] "+&r"(s1), [s2] "+&r"(s2), [s3] "+&r"(s3),
          [key] "+&r"(keys)
        : [box] "r"(kAesSbox), [ones] "r"(0x01010101U)
        : "cc", "memory");
    WriteBigEndian32(outputP, s0);
    WriteBigEndian32(outputP + 4, s1);
    WriteBigEndian32(outputP + 8, s2);
    WriteBigEndian32(outputP + 12, s3);
#undef AES_GATHER
#undef AES_FINAL_COLUMN
#undef AES_COLUMN
#else
    for (u32 round = 1; round < rounds; round++) {
        keys += 4;
        u32 t0 = AesMixColumn(AesSubShiftColumn(s0, s1, s2, s3)) ^ keys[0];
        u32 t1 = AesMixColumn(AesSubShiftColumn(s1, s2, s3, s0)) ^ keys[1];
        u32 t2 = AesMixColumn(AesSubShiftColumn(s2, s3, s0, s1)) ^ keys[2];
        u32 t3 = AesMixColumn(AesSubShiftColumn(s3, s0, s1, s2)) ^ keys[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    AesFinalRound(s0, s1, s2, s3, keys[4], keys[5], keys[6], keys[7], outputP);
#endif
}

static void AesEncrypt(const AliasU32 *keys, const u8 *inputP,
                       u8 *outputP, u32 rounds)
{
    u32 s0 = ReadBigEndian32(inputP) ^ keys[0];
    u32 s1 = ReadBigEndian32(inputP + 4) ^ keys[1];
    u32 s2 = ReadBigEndian32(inputP + 8) ^ keys[2];
    u32 s3 = ReadBigEndian32(inputP + 12) ^ keys[3];
    AesRounds(keys, s0, s1, s2, s3, outputP, rounds);
}

static void GhashShiftRight32(u32 *valueP)
{
    u32 lsb = valueP[3] & 1U;
    valueP[3] = (valueP[3] >> 1) | (valueP[2] << 31);
    valueP[2] = (valueP[2] >> 1) | (valueP[1] << 31);
    valueP[1] = (valueP[1] >> 1) | (valueP[0] << 31);
    valueP[0] = (valueP[0] >> 1) ^ (0xe1000000U & (0U - lsb));
}

typedef AliasU32 GhashEntry[4];

/* Fill one four-bit table and advance power by four reflected shifts. */
static void GhashMakeTable(GhashEntry table[16], u32 power[4])
{
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    /* The four registers hold a big-endian sequence of native words.
     * RRX propagates the carry from word to word, then the last bit
     * selects the reduction polynomial. Save powers 8, 4, 2, 1 and
     * leave the next power available for the low-nibble table. */
    __asm__ volatile(
        "ldmia %[power], {r4-r7}\n\t"
        "mov r2, #128\n\t"
        "1:\n\t"
        "add r3, %[table], r2\n\t"
        "stmia r3, {r4-r7}\n\t"
        "lsrs r4, r4, #1\n\t"
        "rrxs r5, r5\n\t"
        "rrxs r6, r6\n\t"
        "rrxs r7, r7\n\t"
        "eorcs r4, r4, #0xe1000000\n\t"
        "lsr r2, r2, #1\n\t"
        "cmp r2, #16\n\t"
        "bhs 1b\n\t"
        "stmia %[power], {r4-r7}\n\t"
        : : [table] "r"(table), [power] "r"(power)
        : "r2", "r3", "r4", "r5", "r6", "r7", "cc", "memory");
#else
    for (u32 bit = 8; bit != 0; bit >>= 1) {
        for (u32 word = 0; word < 4; word++)
            table[bit][word] = power[word];
        GhashShiftRight32(power);
    }
#endif
    for (u32 word = 0; word < 4; word++) {
        table[0][word] = 0;
        table[3][word] = table[2][word] ^ table[1][word];
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (u32 digit = 1; digit < 4; digit++)
            table[4 + digit][word] = table[4][word] ^ table[digit][word];
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (u32 digit = 1; digit < 8; digit++)
            table[8 + digit][word] = table[8][word] ^ table[digit][word];
    }
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* Fold the two shifts for each limb into the high-nibble XOR. The LDMs
 * read the same two table rows as the byte-wise C loop. Pack four
 * discarded bytes into r12, first byte least significant. Their reduction
 * cannot reach r7 in these four shifts, so apply it just once per word.
 * This is (r12 ^ r12>>1 ^ r12>>2 ^ r12>>7) across limbs r4 and r5. */
#define GHASH_SHIFT(hi, hiShift, lo, loShift) \
    "and r3, r0, #" #hi "\n\t" \
    "mov r12, r12, lsr #8\n\t" \
    "add r3, r1, r3, " hiShift "\n\t" \
    "ldmia r3, {r8-r11}\n\t" \
    "and r3, r0, #" #lo "\n\t" \
    "orr r12, r12, r7, lsl #24\n\t" \
    "add r3, r2, r3, " loShift "\n\t" \
    "eor r7, r11, r7, lsr #8\n\t" \
    "eor r7, r7, r6, lsl #24\n\t" \
    "eor r6, r10, r6, lsr #8\n\t" \
    "eor r6, r6, r5, lsl #24\n\t" \
    "eor r5, r9, r5, lsr #8\n\t" \
    "eor r5, r5, r4, lsl #24\n\t" \
    "eor r4, r8, r4, lsr #8\n\t" \
    "ldmia r3, {r8-r11}\n\t"

#define GHASH_XOR \
    "eor r4, r4, r8\n\t" \
    "eor r5, r5, r9\n\t" \
    "eor r6, r6, r10\n\t" \
    "eor r7, r7, r11\n\t"

#define GHASH_LOAD_WORD \
    "add r3, r3, lr\n\t" \
    "ldr r12, [r0, lr]\n\t" \
    "ldrb r8, [r3, #0]\n\t" \
    "ldrb r9, [r3, #1]\n\t" \
    "ldrb r10, [r3, #2]\n\t" \
    "ldrb r11, [r3, #3]\n\t" \
    "eor r0, r12, r8, lsl #24\n\t" \
    "eor r0, r0, r9, lsl #16\n\t" \
    "eor r0, r0, r10, lsl #8\n\t" \
    "eor r0, r0, r11\n\t"

/* r4-r7 are the accumulator, r8-r11 a table row, lr the word offset.
 * Only the block may be unaligned. Four shifts flush the previous
 * contents of r12 before reduction. Keep x and blockP at sp and sp+4
 * respectively, and save r12 to keep the stack 8-byte aligned. */
__attribute__((naked, noinline))
static void GhashBlock(u32 x[4], const GhashEntry highTable[16],
                       const GhashEntry lowTable[16], const volatile u8 *blockP)
{
    __asm__ volatile(
        "push {r0, r3-r12, lr}\n\t"
        "mov lr, #12\n\t"
        /* The first byte starts with a zero accumulator. Load its high
         * row directly into r4-r7 and skip the first shift. */
        GHASH_LOAD_WORD
        "and r3, r0, #0xf0\n\t"
        "and r12, r0, #0x0f\n\t"
        "add r3, r1, r3\n\t"
        "add r12, r2, r12, lsl #4\n\t"
        "ldmia r3, {r4-r7}\n\t"
        "ldmia r12, {r8-r11}\n\t"
        "mov r12, #0\n\t"
        "b 2f\n\t"
        "1:\n\t"
        "ldmia sp, {r0, r3}\n\t"
        GHASH_LOAD_WORD
        GHASH_SHIFT(0x000000f0, "lsl #0",  0x0000000f, "lsl #4")
        "2:\n\t"
        GHASH_XOR
        GHASH_SHIFT(0x0000f000, "lsr #8",  0x00000f00, "lsr #4")
        GHASH_XOR
        GHASH_SHIFT(0x00f00000, "lsr #16", 0x000f0000, "lsr #12")
        GHASH_XOR
        GHASH_SHIFT(0xf0000000, "lsr #24", 0x0f000000, "lsr #20")
        GHASH_XOR
        "eor r4, r4, r12\n\t"
        "eor r4, r4, r12, lsr #1\n\t"
        "eor r5, r5, r12, lsl #31\n\t"
        "eor r4, r4, r12, lsr #2\n\t"
        "eor r5, r5, r12, lsl #30\n\t"
        "eor r4, r4, r12, lsr #7\n\t"
        "eor r5, r5, r12, lsl #25\n\t"
        "subs lr, lr, #4\n\t"
        "bpl 1b\n\t"
        "ldr r0, [sp]\n\t"
        "stmia r0, {r4-r7}\n\t"
        "pop {r0, r3-r12, lr}\n\t"
        "bx lr\n\t"
    );
}
#undef GHASH_LOAD_WORD
#undef GHASH_XOR
#undef GHASH_SHIFT
#else
static void GhashBlock(u32 x[4], const GhashEntry highTable[16],
                       const GhashEntry lowTable[16], const volatile u8 *blockP)
{
    u32 z0 = 0, z1 = 0, z2 = 0, z3 = 0;
    u32 i, j;
    for (i = 4; i > 0; i--) {
        u32 data = x[i - 1U] ^ ReadBigEndian32(blockP + (i - 1U) * 4U);
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (j = 0; j < 4; j++) {
            const u32 *high = highTable[(data >> 4) & 15U];
            const u32 *low = lowTable[data & 15U];
            /* Eight reflected shifts and the corresponding reduction for the
             * outgoing low byte. The low-nibble table already includes four
             * reflected shifts of H, so both nibbles enter in one step. */
            u32 rem = z3 & 255U;
            z3 = ((z3 >> 8) | (z2 << 24)) ^ low[3] ^ high[3];
            z2 = ((z2 >> 8) | (z1 << 24)) ^ low[2] ^ high[2];
            z1 = ((z1 >> 8) | (z0 << 24)) ^ low[1] ^ high[1];
            z0 = (z0 >> 8) ^ (rem << 24) ^ (rem << 23) ^ (rem << 22) ^
                 (rem << 17) ^ low[0] ^ high[0];
            data >>= 8;
        }
    }
    x[0] = z0; x[1] = z1; x[2] = z2; x[3] = z3;
}
#endif

/* START receives a raw key after the four command bytes. The same space
 * then holds the private record state. The zero row of the high table
 * holds the accumulator between calls and is zero during multiplication. */
typedef struct __attribute__((may_alias)) {
    GhashEntry high[16];
    AliasU32 roundKeys[60];
    u8 counter[16];
    u32 aadLength;
    u32 dataLength;
} GcmState;

#define GCM_STATE_OFFSET 4
#define GCM_PAD_OFFSET (PALM_TLS_ARMLET_DIGIT_BYTES - 1)
typedef char GcmStateFits[
    GCM_STATE_OFFSET + 3 + sizeof(GcmState) <= GCM_PAD_OFFSET ? 1 : -1];

/* Align the word tables even when the 68K request is only byte-aligned.
 * If the caller copied the request to a different alignment between
 * commands, move its opaque state before using the new word addresses. */
static GcmState *GcmRequestState(volatile u8 *requestP, u32 operation)
{
    volatile u8 *storage = requestP + GCM_STATE_OFFSET;
    u32 pad = (u32)(-(__UINTPTR_TYPE__)storage & 3U);
    if (operation != PALM_TLS_ARMLET_AES_GCM_START) {
        u32 oldPad = requestP[GCM_PAD_OFFSET] & 3U;
        if (oldPad < pad) {
            for (u32 i = sizeof(GcmState); i != 0; i--)
                storage[pad + i - 1] = storage[oldPad + i - 1];
        } else if (oldPad > pad) {
            for (u32 i = 0; i < sizeof(GcmState); i++)
                storage[pad + i] = storage[oldPad + i];
        }
    }
    requestP[GCM_PAD_OFFSET] = (u8)pad;
    return (GcmState *)(storage + pad);
}

static u32 Load32(const volatile u8 *bytesP)
{
    return ((u32)bytesP[0]<<24)|((u32)bytesP[1]<<16)|((u32)bytesP[2]<<8)|bytesP[3];
}

static void GcmHashBytes(u32 *xP, const GhashEntry high[16], const GhashEntry low[16],
                         const volatile u8 *dataP, u32 length)
{
    while (length >= 16) {
        GhashBlock(xP, high, low, dataP);
        dataP += 16;
        length -= 16;
    }
    if (length != 0) {
        u8 tail[16] __attribute__((aligned(4))) = {0};
        for (u32 i = 0; i < length; i++) tail[i] = dataP[i];
        GhashBlock(xP, high, low, tail);
    }
}

static u32 AesGcm(volatile u8 *stateP, const volatile u8 *inputP,
                   volatile u8 *outputP, u32 keyLength)
{
    GhashEntry low[16];
    u8 block[16] __attribute__((aligned(4)));
    u8 stream[16] __attribute__((aligned(4)));
    u32 x[4], power[4];
    u32 operation = stateP[0], length = ((u32)stateP[1] << 8) | stateP[2];
    u32 decrypt = stateP[3], offset, index;
    if (keyLength == 0) keyLength = 16;
    if ((keyLength != 16 && keyLength != 32) ||
        operation > PALM_TLS_ARMLET_AES_GCM_FINAL ||
        (operation == PALM_TLS_ARMLET_AES_GCM_START &&
         length > PALM_TLS_ARMLET_DIGIT_BYTES - 12U) ||
        (operation == PALM_TLS_ARMLET_AES_GCM_UPDATE &&
         length > PALM_TLS_ARMLET_AES_GCM_CHUNK))
        return PALM_TLS_ARMLET_ERROR;
    u32 rounds = keyLength == 32 ? 14 : 10;
    GcmState *state = GcmRequestState(stateP, operation);
    if (operation == PALM_TLS_ARMLET_AES_GCM_START) {
        /* Read the caller's key before the high-nibble table replaces it. */
        AesExpand(stateP + 4, state->roundKeys, keyLength, rounds);
        for (index = 0; index < 12; index++) state->counter[index] = inputP[index];
        WriteBigEndian32(state->counter + 12, 1);
        for (index = 0; index < 16; index++) block[index] = 0;
        AesEncrypt(state->roundKeys, block, stream, rounds);
        for (index = 0; index < 4; index++)
            power[index] = ReadBigEndian32(stream + 4U * index);
        GhashMakeTable(state->high, power);
        for (index = 0; index < 4; index++) x[index] = 0;
        state->aadLength = length;
        state->dataLength = 0;
    } else {
        for (index = 0; index < 4; index++) {
            x[index] = state->high[0][index];
            state->high[0][index] = 0;
            power[index] = state->high[1][index];
        }
        /* high[1] already contains H shifted through three bits. */
        GhashShiftRight32(power);
    }
    GhashMakeTable(low, power);
    if (operation == PALM_TLS_ARMLET_AES_GCM_START) {
        GcmHashBytes(x, state->high, low, inputP + 12, length);
    } else if (operation == PALM_TLS_ARMLET_AES_GCM_UPDATE) {
        u32 aligned = ARMLET_ALIGNED(inputP) && ARMLET_ALIGNED(outputP);
        for (offset = 0; offset < length; offset += 16) {
            u32 count = length - offset;
            if (count > 16) count = 16;
            for (index = 16; index > 12; index--)
                if (++state->counter[index - 1] != 0) break;
            AesEncrypt(state->roundKeys, state->counter, stream, rounds);
            if (count == 16U && aligned) {
                /* Retain the ciphertext for GHASH in both directions. */
                const volatile AliasU32 *inWordsP =
                    (const volatile AliasU32 *)(inputP + offset);
                volatile AliasU32 *outWordsP =
                    (volatile AliasU32 *)(outputP + offset);
                const AliasU32 *streamWordsP = (const AliasU32 *)stream;
                AliasU32 *blockWordsP = (AliasU32 *)block;
                if (decrypt) {
                    for (index = 0; index < 4; index++) {
                        u32 source = inWordsP[index];
                        outWordsP[index] = source ^ streamWordsP[index];
                        blockWordsP[index] = source;
                    }
                } else {
                    for (index = 0; index < 4; index++) {
                        u32 cipher = inWordsP[index] ^ streamWordsP[index];
                        outWordsP[index] = cipher;
                        blockWordsP[index] = cipher;
                    }
                }
            } else {
                for (index = 0; index < 16; index++) block[index] = 0;
                for (index = 0; index < count; index++) {
                    u8 source = inputP[offset + index];
                    outputP[offset + index] = (u8)(source ^ stream[index]);
                    block[index] = decrypt ? source : outputP[offset + index];
                }
            }
            GhashBlock(x, state->high, low, block);
        }
        state->dataLength += length;
    } else {
        for (index = 0; index < 16; index++) block[index] = 0;
        WriteBigEndian32(block + 4, state->aadLength << 3);
        WriteBigEndian32(block + 8, state->dataLength >> 29);
        WriteBigEndian32(block + 12, state->dataLength << 3);
        /* Hash the lengths on a copy so FINAL can be repeated. */
        u32 finalX[4];
        for (index = 0; index < 4; index++) finalX[index] = x[index];
        GhashBlock(finalX, state->high, low, block);
        for (index = 0; index < 12; index++) block[index] = state->counter[index];
        WriteBigEndian32(block + 12, 1);
        AesEncrypt(state->roundKeys, block, stream, rounds);
        for (index = 0; index < 4; index++)
            WriteBigEndian32(outputP + 4U * index,
                             finalX[index] ^ ReadBigEndian32(stream + 4U * index));
    }
    for (index = 0; index < 4; index++)
        state->high[0][index] = x[index];
    ClearSecret(low, sizeof(low));
    ClearSecret(power, sizeof(power));
    ClearSecret(stream, sizeof(stream));
    return PALM_TLS_ARMLET_SUCCESS;
}

typedef struct __attribute__((may_alias)) {
    AliasU32 keys[60];
    GhashEntry high[16], low[16];
} GcmKeyMaterial;

typedef struct __attribute__((may_alias)) {
    GcmKeyMaterial material;
    u32 keyLength;
} GcmKeyCache;

typedef struct __attribute__((may_alias)) {
    u32 x[4];
    AliasU32 prefix[4];
    u8 stream[16], tagMask[16];
} GcmRecordWork;

typedef char GcmCacheSize[sizeof(GcmKeyCache) == PALM_TLS_ARMLET_GCM_CACHE_BYTES ? 1 : -1];
typedef char GcmRecordFits[sizeof(GcmRecordWork) + sizeof(GcmKeyMaterial) + 3 <=
                           2 * PALM_TLS_ARMLET_DIGIT_BYTES ? 1 : -1];

/* Contribution to MixColumns of the last substituted byte alone.
 * In the other three rows the same coefficients rotate by one byte. */
static __inline__ u32 AesMixLastByte(u32 value)
{
    u32 twice = ((value << 1) & 255U) ^ (0x1bU & (0U - (value >> 7)));
    /* Build the four byte coefficients [1, 1, 3, 2] with shifts and XORs. */
    u32 pair = (value << 16) ^ twice;
    return pair ^ (pair << 8) ^ (value << 8);
}

/* Within a group of 256 counters only the low byte varies. ShiftRows
 * moves it into column zero of round one. Each column of round two then
 * has just one varying byte. MixColumns is linear, so the contributions
 * of the other three bytes can be folded into the round keys. */
static __attribute__((noinline)) u32 GcmCtrPrefix(
    AliasU32 prefix[4], const AliasU32 *keys, u32 s0, u32 s1, u32 s2, u32 s3)
{
    u32 t1 = AesMixColumn(AesSubShiftColumn(s1, s2, s3, s0)) ^ keys[5];
    u32 t2 = AesMixColumn(AesSubShiftColumn(s2, s3, s0, s1)) ^ keys[6];
    u32 t3 = AesMixColumn(AesSubShiftColumn(s3, s0, s1, s2)) ^ keys[7];
    prefix[0] = AesMixColumn(AesSubShiftColumn(0, t1, t2, t3) & 0x00ffffffU) ^ keys[8];
    prefix[1] = AesMixColumn(AesSubShiftColumn(t1, t2, t3, 0) & 0xffffff00U) ^ keys[9];
    prefix[2] = AesMixColumn(AesSubShiftColumn(t2, t3, 0, t1) & 0xffff00ffU) ^ keys[10];
    prefix[3] = AesMixColumn(AesSubShiftColumn(t3, 0, t1, t2) & 0xff00ffffU) ^ keys[11];
    return AesMixColumn(AesSubShiftColumn(s0, s1, s2, 0) & 0xffffff00U) ^ keys[4];
}

static void GcmRecordCtr(GcmRecordWork *work, const AliasU32 *keys, u32 rounds,
                         const u8 *src, u8 *dst, u32 length)
{
    /* A forward XOR is safe for disjoint buffers, exact in-place use, and
     * output below the input. Stage just the backwards-overlap case. */
    if ((__UINTPTR_TYPE__)dst > (__UINTPTR_TYPE__)src &&
        (__UINTPTR_TYPE__)dst - (__UINTPTR_TYPE__)src < length) {
        for (u32 i = length; i != 0; i--) dst[i - 1] = src[i - 1];
        src = dst;
    }
    u32 aligned = ARMLET_ALIGNED(src) && ARMLET_ALIGNED(dst);
    /* Save the nonce after AddRoundKey before GcmCtrPrefix overwrites it. */
    AliasU32 *prefix = work->prefix;
    u32 s0 = prefix[0], s1 = prefix[1], s2 = prefix[2];
    u32 k3 = keys[3];
    u32 partial = 0;
    for (u32 offset = 0; offset < length; offset += 16) {
        /* inc32(J0) starts at two. Rebuild on each carry into byte 14. */
        u32 counter = 2U + (offset >> 4);
        u32 s3 = counter ^ k3;
        /* The preparation pays off from the third block onward. */
        if (length > 32) {
            if (counter == 2 || (counter & 255U) == 0)
                partial = GcmCtrPrefix(prefix, keys, s0, s1, s2, s3);
            u32 t0 = partial ^ AesMixLastByte(kAesSbox[s3 & 255U]);
            u32 u0 = prefix[0] ^ RotateRight(AesMixLastByte(kAesSbox[t0 >> 24]), 8);
            u32 u1 = prefix[1] ^ AesMixLastByte(kAesSbox[t0 & 255U]);
            u32 u2 = prefix[2] ^ RotateRight(AesMixLastByte(kAesSbox[(t0 >> 8) & 255U]), 24);
            u32 u3 = prefix[3] ^ RotateRight(AesMixLastByte(kAesSbox[(t0 >> 16) & 255U]), 16);
            AesRounds(keys + 8, u0, u1, u2, u3, work->stream, rounds - 2);
        } else {
            AesRounds(keys, s0, s1, s2, s3, work->stream, rounds);
        }
        u32 count = length - offset;
        if (count >= 16 && aligned) {
            const AliasU32 *in = (const AliasU32 *)(src + offset);
            AliasU32 *out = (AliasU32 *)(dst + offset);
            const AliasU32 *stream = (const AliasU32 *)work->stream;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
            for (u32 i = 0; i < 4; i++) out[i] = in[i] ^ stream[i];
        } else if (count >= 16) {
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
            for (u32 i = 0; i < 16; i++)
                dst[offset + i] = src[offset + i] ^ work->stream[i];
        } else {
            for (u32 i = 0; i < count; i++)
                dst[offset + i] = src[offset + i] ^ work->stream[i];
        }
    }
}

static u32 AddressRangeValid(u32 address, u32 length)
{
    return length == 0 || (address != 0 && length - 1 <= 0xffffffffU - address);
}

/* Reject an external key context that would be overwritten by the request
 * or interpreted as record data. The subtraction also works at address 0. */
static u32 GcmCacheOverlaps(__UINTPTR_TYPE__ cache, __UINTPTR_TYPE__ other, u32 length)
{
    return length != 0 && (other < cache ? cache - other < length :
                           other - cache < PALM_TLS_ARMLET_GCM_CACHE_BYTES);
}

static void GcmExpandKey(const volatile u8 *key, u32 keyLength,
                         GcmKeyMaterial *material, u8 *hash, u32 *x)
{
    static const u8 zero[16] = {0};
    u32 rounds = keyLength == 32 ? 14 : 10;
    AesExpand(key, material->keys, keyLength, rounds);
    /* Don't retain the end of a previous AES-256 schedule on rekey. */
    if (keyLength == 16)
        ClearSecret(material->keys + 44, 16 * sizeof(material->keys[0]));
    AesEncrypt(material->keys, zero, hash, rounds);
    for (u32 i = 0; i < 4; i++) x[i] = ReadBigEndian32(hash + 4 * i);
    GhashMakeTable(material->high, x);
    GhashMakeTable(material->low, x);
}

_Static_assert(PALM_TLS_ARMLET_GCM_PREPARE_CACHE_OFFSET + 3 + sizeof(GcmKeyCache)
               <= PALM_TLS_ARMLET_OUTPUT_OFFSET, "cache overlaps AES schedule");
_Static_assert(sizeof(((GcmKeyMaterial *)0)->keys) == PALM_TLS_ARMLET_GCM_SCHEDULE_BYTES,
               "AES schedule size");

static u32 AesGcmPrepare(volatile u8 *request)
{
    volatile u8 *key = request + PALM_TLS_ARMLET_LEFT_OFFSET;
    volatile u8 *storage = request + PALM_TLS_ARMLET_GCM_PREPARE_CACHE_OFFSET;
    volatile u8 *output = request + PALM_TLS_ARMLET_OUTPUT_OFFSET;
    u32 length = request[1], x[4];
    if ((length != 16 && length != 32) || request[2]) {
        ClearSecret(key, 32);
        return PALM_TLS_ARMLET_ERROR;
    }
    GcmKeyCache *cache = (GcmKeyCache *)(storage + (-(__UINTPTR_TYPE__)storage & 3U));
    GcmExpandKey(key, length, &cache->material,
        (u8 *)(output + PALM_TLS_ARMLET_GCM_SCHEDULE_BYTES), x);
    cache->keyLength = length;
    ClearSecret(key, 32);
    ClearSecret(x, sizeof(x));
    for (u32 i = 0; i < 60; i++)
        WriteBigEndian32(output + 4 * i, cache->material.keys[i]);
    return PALM_TLS_ARMLET_SUCCESS;
}

/* The ARMlet runs little-endian. Preserve native host tests too. */
static __inline__ u32 GcmBigEndianWord(u32 value)
{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return value;
#else
    return __builtin_bswap32(value);
#endif
}

static u32 AesGcmRecord(volatile u8 *request)
{
    volatile u8 *fields = request + PALM_TLS_ARMLET_LEFT_OFFSET;
    volatile u8 *scratch = request + PALM_TLS_ARMLET_RIGHT_OFFSET;
    u32 keyLength = request[1], tagLength = request[2];
    u32 cached = request[3] == PALM_TLS_ARMLET_COMMAND_AES_GCM_CACHED_RECORD;
    u32 decrypt = fields[PALM_TLS_ARMLET_GCM_RECORD_DECRYPT];
    u32 srcAddr = Load32(fields + PALM_TLS_ARMLET_GCM_RECORD_INPUT);
    u32 dstAddr = Load32(fields + PALM_TLS_ARMLET_GCM_RECORD_OUTPUT);
    u32 length = Load32(fields + PALM_TLS_ARMLET_GCM_RECORD_LENGTH);
    u32 aadAddr = Load32(fields + PALM_TLS_ARMLET_GCM_RECORD_AAD);
    u32 aadLength = Load32(fields + PALM_TLS_ARMLET_GCM_RECORD_AAD_LENGTH);
    volatile u8 *key = fields + PALM_TLS_ARMLET_GCM_RECORD_KEY;
    volatile u8 *tag = fields + PALM_TLS_ARMLET_GCM_RECORD_TAG;
    if ((keyLength != 16 && keyLength != 32) || tagLength == 0 || tagLength > 16 ||
        decrypt > 1 || length > PALM_TLS_ARMLET_GCM_RECORD_MAX_LENGTH ||
        aadLength > PALM_TLS_ARMLET_GCM_RECORD_MAX_LENGTH ||
        !AddressRangeValid(srcAddr, length) || !AddressRangeValid(dstAddr, length) ||
        !AddressRangeValid(aadAddr, aadLength)) {
        ClearSecret(key, 32);
        return PALM_TLS_ARMLET_ERROR;
    }

    GcmRecordWork *work = (GcmRecordWork *)(scratch + (-(__UINTPTR_TYPE__)scratch & 3U));
    u32 rounds = keyLength == 32 ? 14 : 10;
    const u8 *src = length ? ARMLET_POINTER(srcAddr) : 0;
    u8 *dst = length ? ARMLET_POINTER(dstAddr) : 0;
    const u8 *aad = aadLength ? ARMLET_POINTER(aadAddr) : 0;
    /* Without an external cache the key material follows this record's
     * scratch in the reusable request and is wiped when the call returns. */
    GcmKeyMaterial *material = (GcmKeyMaterial *)(work + 1);
    GcmKeyCache *cache = 0;
    u32 prepare = 1;
    if (cached) {
        u32 address = Load32(fields + PALM_TLS_ARMLET_GCM_CACHE_ADDRESS);
        prepare = fields[PALM_TLS_ARMLET_GCM_CACHE_INIT];
        if (prepare > 1 || (address & 3U) ||
            !AddressRangeValid(address, sizeof(GcmKeyCache)) ||
            GcmCacheOverlaps(address, srcAddr, length) ||
            GcmCacheOverlaps(address, dstAddr, length) ||
            GcmCacheOverlaps(address, aadAddr, aadLength)) {
            ClearSecret(key, 32);
            return PALM_TLS_ARMLET_ERROR;
        }
        cache = (GcmKeyCache *)ARMLET_POINTER(address);
        if (GcmCacheOverlaps((__UINTPTR_TYPE__)cache, (__UINTPTR_TYPE__)request,
                PALM_TLS_ARMLET_HEADER_SIZE + 3 * PALM_TLS_ARMLET_DIGIT_BYTES) ||
            (!prepare && cache->keyLength != keyLength)) {
            ClearSecret(key, 32);
            return PALM_TLS_ARMLET_ERROR;
        }
        material = &cache->material;
    }
    if (prepare) {
        GcmExpandKey(key, keyLength, material, work->stream, work->x);
        if (cache) cache->keyLength = keyLength;
    }
    ClearSecret(key, 32);
    for (u32 i = 0; i < 4; i++) work->x[i] = 0;
    /* J0 and every payload counter share the nonce and first three
     * AddRoundKey words. Keep their XOR in scratch until CTR starts. */
    const AliasU32 *keys = material->keys;
    const volatile u8 *nonce = fields + PALM_TLS_ARMLET_GCM_RECORD_NONCE;
    work->prefix[0] = ReadBigEndian32(nonce) ^ keys[0];
    work->prefix[1] = ReadBigEndian32(nonce + 4) ^ keys[1];
    work->prefix[2] = ReadBigEndian32(nonce + 8) ^ keys[2];
    AesRounds(keys, work->prefix[0], work->prefix[1], work->prefix[2],
              keys[3] ^ 1U, work->tagMask, rounds);

    GcmHashBytes(work->x, material->high, material->low, aad, aadLength);
    if (!decrypt) GcmRecordCtr(work, keys, rounds, src, dst, length);
    GcmHashBytes(work->x, material->high, material->low, decrypt ? src : dst, length);
    /* The keystream buffer is idle during GHASH in both directions.
     * Use it for the two big-endian 64-bit lengths in bits. */
    AliasU32 *lengths = (AliasU32 *)work->stream;
    lengths[0] = lengths[2] = 0;
    lengths[1] = GcmBigEndianWord(aadLength << 3);
    lengths[3] = GcmBigEndianWord(length << 3);
    GhashBlock(work->x, material->high, material->low, work->stream);
    /* Convert the GHASH accumulator to wire order before the word-wise
     * XOR with the tag mask. Truncated tags only touch the requested bytes. */
    AliasU32 *computed = (AliasU32 *)work->tagMask;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 i = 0; i < 4; i++)
        computed[i] ^= GcmBigEndianWord(work->x[i]);
    u32 status = PALM_TLS_ARMLET_SUCCESS;
    if (decrypt) {
        u32 difference = 0;
        if (tagLength == 16 && ARMLET_ALIGNED(tag)) {
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
            for (u32 i = 0; i < 4; i++)
                difference |= computed[i] ^ ((const volatile AliasU32 *)tag)[i];
        } else {
            for (u32 i = 0; i < tagLength; i++)
                difference |= work->tagMask[i] ^ tag[i];
        }
        if (difference == 0) GcmRecordCtr(work, keys, rounds, src, dst, length);
        else status = PALM_TLS_ARMLET_AUTH_FAILED;
    } else if (tagLength == 16 && ARMLET_ALIGNED(tag)) {
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (u32 i = 0; i < 4; i++) ((volatile AliasU32 *)tag)[i] = computed[i];
    } else {
        for (u32 i = 0; i < tagLength; i++) tag[i] = work->tagMask[i];
    }
    if (!cached) ClearSecret(material, sizeof(*material));
    ClearSecret(work, sizeof(*work));
    return status;
}

/* ChaCha20 and Poly1305 are little-endian, like the ARM, so aligned record
 * data is read and written a word at a time. */

static __inline__ u32 LoadLittle32(const u8 *bytesP)
{
    return (u32)bytesP[0] | ((u32)bytesP[1] << 8) | ((u32)bytesP[2] << 16) |
        ((u32)bytesP[3] << 24);
}

static __inline__ void StoreLittle32(u8 *bytesP, u32 value)
{
    bytesP[0] = (u8)value; bytesP[1] = (u8)(value >> 8);
    bytesP[2] = (u8)(value >> 16); bytesP[3] = (u8)(value >> 24);
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* At quarter-round boundaries the logical B and D words are ROR(B,25) and
 * ROR(D,24). Fold those rotations into the next ADD or EOR. Interleave two
 * independent quarters so an XScale ALU result is ready for the shifter. */
#define CHACHA_SHIFT(op, dst, a, b, rotation) \
    #op " " #dst ", " #a ", " #b ", ror #" #rotation "\n\t"
#define CHACHA_PAIR(b0, c0, d0, b1, c1, d1) \
    CHACHA_SHIFT(add, r12, r12, b0, 25) CHACHA_SHIFT(add, lr, lr, b1, 25) \
    CHACHA_SHIFT(eor, d0, r12, d0, 24)  CHACHA_SHIFT(eor, d1, lr, d1, 24) \
    CHACHA_SHIFT(add, c0, c0, d0, 16)    CHACHA_SHIFT(add, c1, c1, d1, 16) \
    CHACHA_SHIFT(eor, b0, c0, b0, 25)    CHACHA_SHIFT(eor, b1, c1, b1, 25) \
    CHACHA_SHIFT(add, r12, r12, b0, 20) CHACHA_SHIFT(add, lr, lr, b1, 20) \
    CHACHA_SHIFT(eor, d0, r12, d0, 16)  CHACHA_SHIFT(eor, d1, lr, d1, 16) \
    CHACHA_SHIFT(add, c0, c0, d0, 24)    CHACHA_SHIFT(add, c1, c1, d1, 24) \
    CHACHA_SHIFT(eor, b0, c0, b0, 20)    CHACHA_SHIFT(eor, b1, c1, b1, 20)

#define CHACHA_DOUBLE(count) \
    CHACHA_PAIR(r0, r4, r8, r1, r5, r9)     /* columns 0, 1 */ \
    "stmia sp, {r12, lr}\n\t" \
    "ldr r12, [sp, #8]\n\t" \
    "ldr lr, [sp, #12]\n\t" \
    CHACHA_PAIR(r2, r6, r10, r3, r7, r11)   /* columns 2, 3 */ \
    CHACHA_PAIR(r3, r4, r9, r0, r5, r10)    /* diagonals 2, 3 */ \
    "str r12, [sp, #8]\n\t" \
    "str lr, [sp, #12]\n\t" \
    count \
    "ldmia sp, {r12, lr}\n\t" \
    CHACHA_PAIR(r1, r6, r11, r2, r7, r8)    /* diagonals 0, 1 */

/* r0-r3 hold row B, r4-r7 row C, and r8-r11 row D. r12 and lr
 * alternate between the two pairs of row A. The first four stack words
 * hold A, the fifth the round counter. The two saved pointers at sp+20
 * and sp+24 address the original state and the distinct output block. */
__attribute__((naked, noinline))
static void ChaChaBlock(const u32 *inputP, u32 *outputP)
{
    __asm__ volatile(
        "push {r0, r1, r4-r11, lr}\n\t"
        "sub sp, sp, #20\n\t"
        "mov r12, r0\n\t"
        "ldmia r12!, {r0-r3}\n\t"
        "stmia sp, {r0-r3}\n\t"
        "mov r0, #5\n\t"
        "str r0, [sp, #16]\n\t"
        "ldmia r12, {r0-r11}\n\t"
        "mov r0, r0, ror #7\n\t"
        "mov r1, r1, ror #7\n\t"
        "mov r2, r2, ror #7\n\t"
        "mov r3, r3, ror #7\n\t"
        "mov r8, r8, ror #8\n\t"
        "mov r9, r9, ror #8\n\t"
        "mov r10, r10, ror #8\n\t"
        "mov r11, r11, ror #8\n\t"
        "ldmia sp, {r12, lr}\n\t"
        "1:\n\t"
        /* Five iterations of two double rounds give all twenty rounds.
         * The final quarter pair preserves the loop counter's flags. */
        CHACHA_DOUBLE("")
        CHACHA_DOUBLE(
            "ldr r12, [sp, #16]\n\t"
            "subs r12, r12, #1\n\t"
            "str r12, [sp, #16]\n\t")
        "bne 1b\n\t"
        "stmia sp, {r12, lr}\n\t"
        /* Fold the final B and D rotations into feed-forward. Store D
         * first to free r8-r11 for the other input rows, then work back
         * to row A with decrement-before loads and stores. */
        "ldr r12, [sp, #20]\n\t"
        "ldr lr, [r12, #48]\n\t"
        "add r8, lr, r8, ror #24\n\t"
        "ldr lr, [r12, #52]\n\t"
        "add r9, lr, r9, ror #24\n\t"
        "ldr lr, [r12, #56]\n\t"
        "add r10, lr, r10, ror #24\n\t"
        "ldr lr, [r12, #60]\n\t"
        "add r11, lr, r11, ror #24\n\t"
        "ldr lr, [sp, #24]\n\t"
        "add r12, r12, #48\n\t"
        "add lr, lr, #48\n\t"
        "stmia lr, {r8-r11}\n\t"
        "ldmdb r12!, {r8-r11}\n\t"
        "add r4, r8, r4\n\t"
        "add r5, r9, r5\n\t"
        "add r6, r10, r6\n\t"
        "add r7, r11, r7\n\t"
        "stmdb lr!, {r4-r7}\n\t"
        "ldmdb r12!, {r8-r11}\n\t"
        "add r0, r8, r0, ror #25\n\t"
        "add r1, r9, r1, ror #25\n\t"
        "add r2, r10, r2, ror #25\n\t"
        "add r3, r11, r3, ror #25\n\t"
        "stmdb lr!, {r0-r3}\n\t"
        "ldmia sp, {r0-r3}\n\t"
        "ldmdb r12, {r8-r11}\n\t"
        "add r0, r8, r0\n\t"
        "add r1, r9, r1\n\t"
        "add r2, r10, r2\n\t"
        "add r3, r11, r3\n\t"
        "stmdb lr, {r0-r3}\n\t"
        /* Erase the four spilled state words. */
        "mov r0, #0\n\t"
        "mov r1, #0\n\t"
        "mov r2, #0\n\t"
        "mov r3, #0\n\t"
        "stmia sp, {r0-r3}\n\t"
        "add sp, sp, #20\n\t"
        "pop {r0, r1, r4-r11, lr}\n\t"
        "bx lr\n\t"
    );
}
#undef CHACHA_DOUBLE
#undef CHACHA_PAIR
#undef CHACHA_SHIFT
#else
static __inline__ u32 RotateLeft(u32 value, u32 count)
{
    return (value << count) | (value >> (32U - count));
}

#define CHACHA_QUARTER(a, b, c, d) \
    a += b; d = RotateLeft(d ^ a, 16); \
    c += d; b = RotateLeft(b ^ c, 12); \
    a += b; d = RotateLeft(d ^ a, 8); \
    c += d; b = RotateLeft(b ^ c, 7)

static void ChaChaBlock(const u32 *inputP, u32 *outputP)
{
    u32 x0 = inputP[0], x1 = inputP[1], x2 = inputP[2], x3 = inputP[3];
    u32 x4 = inputP[4], x5 = inputP[5], x6 = inputP[6], x7 = inputP[7];
    u32 x8 = inputP[8], x9 = inputP[9], x10 = inputP[10], x11 = inputP[11];
    u32 x12 = inputP[12], x13 = inputP[13], x14 = inputP[14], x15 = inputP[15];
    u32 round;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (round = 0; round < 10; round++) {
        CHACHA_QUARTER(x0, x4, x8, x12);
        CHACHA_QUARTER(x1, x5, x9, x13);
        CHACHA_QUARTER(x2, x6, x10, x14);
        CHACHA_QUARTER(x3, x7, x11, x15);
        CHACHA_QUARTER(x0, x5, x10, x15);
        CHACHA_QUARTER(x1, x6, x11, x12);
        CHACHA_QUARTER(x2, x7, x8, x13);
        CHACHA_QUARTER(x3, x4, x9, x14);
    }
    outputP[0] = x0 + inputP[0]; outputP[1] = x1 + inputP[1];
    outputP[2] = x2 + inputP[2]; outputP[3] = x3 + inputP[3];
    outputP[4] = x4 + inputP[4]; outputP[5] = x5 + inputP[5];
    outputP[6] = x6 + inputP[6]; outputP[7] = x7 + inputP[7];
    outputP[8] = x8 + inputP[8]; outputP[9] = x9 + inputP[9];
    outputP[10] = x10 + inputP[10]; outputP[11] = x11 + inputP[11];
    outputP[12] = x12 + inputP[12]; outputP[13] = x13 + inputP[13];
    outputP[14] = x14 + inputP[14]; outputP[15] = x15 + inputP[15];
}

#undef CHACHA_QUARTER
#endif

/* XORs length bytes with the key stream from block counter 1. */
static void ChaChaCrypt(u32 *stateP, const u8 *inputP, u8 *outputP,
                        u32 length)
{
    u32 stream[16];
    u32 index;
    stateP[12] = 1;
    while (length >= 64U) {
        ChaChaBlock(stateP, stream);
        if (ARMLET_ALIGNED(inputP) && ARMLET_ALIGNED(outputP)) {
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
            /* Read each group before storing it so input and output
             * can be the same buffer. Each operand advances separately. */
            const u32 *streamP = stream;
            __asm__ volatile(
                ".rept 4\n\t"
                "ldmia %[src]!, {r0-r3}\n\t"
                "ldmia %[ks]!, {r4, r5, r12, lr}\n\t"
                "eor r0, r0, r4\n\t"
                "eor r1, r1, r5\n\t"
                "eor r2, r2, r12\n\t"
                "eor r3, r3, lr\n\t"
                "stmia %[dst]!, {r0-r3}\n\t"
                ".endr\n\t"
                : [src] "+&r"(inputP), [ks] "+&r"(streamP), [dst] "+&r"(outputP)
                :
                : "r0", "r1", "r2", "r3", "r4", "r5", "r12", "lr", "memory");
#else
            const AliasU32 *inWordsP = (const AliasU32 *)inputP;
            AliasU32 *outWordsP = (AliasU32 *)outputP;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
            for (index = 0; index < 16; index++)
                outWordsP[index] = inWordsP[index] ^ stream[index];
            inputP += 64;
            outputP += 64;
#endif
        } else {
            const u8 *bytes = (const u8 *)stream;
            u32 head = 4U - ((__UINTPTR_TYPE__)inputP & 3U);
            if (head < 4U && ARMLET_ALIGNED(outputP + head)) {
                /* Equal offsets, including in-place. After 1..3 bytes
                 * both pointers are aligned. Shift adjacent keystream
                 * words for the next 60 bytes, then finish bytewise. */
                u32 shift = 8U * head;
                const AliasU32 *in = (const AliasU32 *)(inputP + head);
                AliasU32 *out = (AliasU32 *)(outputP + head);
                for (index = 0; index < head; index++)
                    outputP[index] = inputP[index] ^ bytes[index];
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
                for (index = 0; index < 15; index++)
                    out[index] = in[index] ^ (stream[index] >> shift) ^
                        (stream[index + 1] << (32U - shift));
                for (index = head + 60U; index < 64U; index++)
                    outputP[index] = inputP[index] ^ bytes[index];
            } else {
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#endif
                for (index = 0; index < 16U; index++)
                    StoreLittle32(outputP + index * 4U,
                        LoadLittle32(inputP + index * 4U) ^ stream[index]);
            }
            inputP += 64;
            outputP += 64;
        }
        stateP[12]++;
        length -= 64U;
    }
    if (length != 0) {
        ChaChaBlock(stateP, stream);
        /* Only consume complete input words. For an in-place or equally
         * aligned pair, peel up to three bytes and align the keystream
         * with shifts. Its last word is still inside the 64-byte block. */
        index = 0;
        if (length >= 4U && ARMLET_ALIGNED(inputP) && ARMLET_ALIGNED(outputP)) {
            const AliasU32 *in = (const AliasU32 *)inputP;
            AliasU32 *out = (AliasU32 *)outputP;
            for (u32 i = 0; i < length / 4U; i++)
                out[i] = in[i] ^ stream[i];
            index = length & ~3U;
        } else if (length >= 8U && !ARMLET_ALIGNED(inputP) &&
                   (((__UINTPTR_TYPE__)inputP ^ (__UINTPTR_TYPE__)outputP) & 3U) == 0) {
            u32 head = 4U - ((__UINTPTR_TYPE__)inputP & 3U);
            u32 shift = 8U * head;
            const AliasU32 *in = (const AliasU32 *)(inputP + head);
            AliasU32 *out = (AliasU32 *)(outputP + head);
            for (; index < head; index++)
                outputP[index] = inputP[index] ^ ((const u8 *)stream)[index];
            for (u32 i = 0; i < (length - head) / 4U; i++)
                out[i] = in[i] ^ (stream[i] >> shift) ^ (stream[i + 1] << (32U - shift));
            index += (length - head) & ~3U;
        }
        for (; index < length; index++)
            outputP[index] = inputP[index] ^ ((const u8 *)stream)[index];
    }
    ClearSecret(stream, sizeof(stream));
}

/* Poly1305 in radix 2^32. Clamping makes r1..r3 multiples of four.
 * Since 2^130 = 5 mod p, use s = 5*r/4 for terms at bit 128 and
 * above. Only h4*r0 and the carry into bit 128 need a separate fold. */
typedef struct Poly1305 {
    u32 r[4];
    u32 h[5];
    u32 pad[4];
} Poly1305;

static void PolyInit(Poly1305 *polyP, const u32 *keyP)
{
    polyP->r[0] = keyP[0] & 0x0fffffffU;
    polyP->r[1] = keyP[1] & 0x0ffffffcU;
    polyP->r[2] = keyP[2] & 0x0ffffffcU;
    polyP->r[3] = keyP[3] & 0x0ffffffcU;
    polyP->h[0] = polyP->h[1] = polyP->h[2] = polyP->h[3] = polyP->h[4] = 0;
    polyP->pad[0] = keyP[4];
    polyP->pad[1] = keyP[5];
    polyP->pad[2] = keyP[6];
    polyP->pad[3] = keyP[7];
}

/* Adds whole 16-byte blocks; the last partial one is zero-padded, as the
 * AEAD construction pads AAD and ciphertext. */
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* After reading 1..3 leading bytes, r6-r8 hold three aligned words
 * and r12 holds the remaining 3..1 bytes. No load crosses the block. */
#define POLY_JOIN_WORDS(head, tail) \
    "orr r5, r5, r6, lsl #" #head "\n\t" \
    "mov r6, r6, lsr #" #tail "\n\t" \
    "orr r6, r6, r7, lsl #" #head "\n\t" \
    "mov r7, r7, lsr #" #tail "\n\t" \
    "orr r7, r7, r8, lsl #" #head "\n\t" \
    "mov r8, r8, lsr #" #tail "\n\t" \
    "orr r8, r8, r12, lsl #" #head "\n\t"

/* Keep h in r0-r4. The stack holds the context, next byte and length.
 * Only the public length and alignment affect branches and addresses. */
_Static_assert(__builtin_offsetof(Poly1305, h) == 16, "Poly1305 accumulator offset");
__attribute__((naked, noinline))
static void PolyPadded(Poly1305 *polyP, const u8 *dataP, u32 length)
{
    __asm__ volatile(
        "cmp r2, #0\n\t"
        "bxeq lr\n\t"
        "push {r0-r2, r4-r11, lr}\n\t"
        "add r3, r0, #16\n\t"
        "ldmia r3, {r0-r4}\n\t"
        "ldmia sp, {r9-r11}\n\t"
        "1: subs r11, r11, #16\n\t"
        "blo 5f\n\t"
        "ands r12, r10, #3\n\t"
        "bne 2f\n\t"
        "ldmia r10!, {r5-r8}\n\t"
        "6: stmib sp, {r10, r11}\n\t"
        "adds r0, r0, r5\n\t"
        "adcs r1, r1, r6\n\t"
        "adcs r2, r2, r7\n\t"
        "adcs r3, r3, r8\n\t"
        "adc r4, r4, #1\n\t"

        /* r5-r8 = r[0..3], r9-r11 = 5*r[1..3]/4. */
        "ldmia r9, {r5-r8}\n\t"
        "add r9, r6, r6, lsr #2\n\t"
        "add r10, r7, r7, lsr #2\n\t"
        "add r11, r8, r8, lsr #2\n\t"
        "umull r12, lr, r0, r5\n\t"
        "umlal r12, lr, r1, r11\n\t"
        "umlal r12, lr, r2, r10\n\t"
        "umlal r12, lr, r3, r9\n\t"

        /* Each column starts with the preceding carry plus h4*s[i].
         * With h4 <= 6, r[i] < 2^28 and s[i] < 5*2^26, that sum is
         * below (20 + 6*5)*2^26 and fits in one word. Recycle the
         * consumed s register as the new high word. */
        "mla lr, r4, r9, lr\n\t"
        "mov r9, #0\n\t"
        "umlal lr, r9, r0, r6\n\t"
        "umlal lr, r9, r1, r5\n\t"
        "umlal lr, r9, r2, r11\n\t"
        "umlal lr, r9, r3, r10\n\t"

        "mla r9, r4, r10, r9\n\t"
        "mov r10, #0\n\t"
        "umlal r9, r10, r0, r7\n\t"
        "umlal r9, r10, r1, r6\n\t"
        "umlal r9, r10, r2, r5\n\t"
        "umlal r9, r10, r3, r11\n\t"

        "mla r10, r4, r11, r10\n\t"
        "mov r11, #0\n\t"
        "umlal r10, r11, r0, r8\n\t"
        "umlal r10, r11, r1, r7\n\t"
        "umlal r10, r11, r2, r6\n\t"
        "umlal r10, r11, r3, r5\n\t"
        "mla r11, r4, r5, r11\n\t"

        /* Fold the bits above bit 129 back into the low word. */
        "bic r0, r11, #3\n\t"
        "add r0, r0, r11, lsr #2\n\t"
        "and r4, r11, #3\n\t"
        "adds r0, r12, r0\n\t"
        "adcs r1, lr, #0\n\t"
        "adcs r2, r9, #0\n\t"
        "adcs r3, r10, #0\n\t"
        "adc r4, r4, #0\n\t"
        "ldmia sp, {r9-r11}\n\t"
        "cmp r11, #0\n\t"
        "bne 1b\n\t"
        "add r9, r9, #16\n\t"
        "stmia r9, {r0-r4}\n\t"
        "mov r3, #0\n\t"
        "mov r12, #0\n\t"
        "pop {r0-r2, r4-r11, lr}\n\t"
        "bx lr\n\t"

        "2: cmp r12, #2\n\t"
        "blo 3f\n\t"
        "bhi 4f\n\t"
        "ldrh r5, [r10], #2\n\t"
        "ldmia r10!, {r6-r8}\n\t"
        "ldrh r12, [r10], #2\n\t"
        POLY_JOIN_WORDS(16, 16)
        "b 6b\n\t"
        "3: ldrb r5, [r10], #1\n\t"
        "ldrh r12, [r10], #2\n\t"
        "orr r5, r5, r12, lsl #8\n\t"
        "ldmia r10!, {r6-r8}\n\t"
        "ldrb r12, [r10], #1\n\t"
        POLY_JOIN_WORDS(24, 8)
        "b 6b\n\t"
        "4: ldrb r5, [r10], #1\n\t"
        "ldmia r10!, {r6-r8}\n\t"
        "ldrh r12, [r10], #2\n\t"
        "ldrb lr, [r10], #1\n\t"
        "orr r12, r12, lr, lsl #16\n\t"
        POLY_JOIN_WORDS(8, 24)
        "b 6b\n\t"

        /* Copy exactly 1..15 tail bytes into a zero-padded final block. */
        "5: add r11, r11, #16\n\t"
        "mov r5, #0\n\t"
        "mov r6, #0\n\t"
        "mov r7, #0\n\t"
        "mov r8, #0\n\t"
        "push {r5-r8}\n\t"
        "7: subs r11, r11, #1\n\t"
        "ldrb r12, [r10, r11]\n\t"
        "strb r12, [sp, r11]\n\t"
        "bne 7b\n\t"
        "pop {r5-r8}\n\t"
        "b 6b\n\t"
    );
}
#undef POLY_JOIN_WORDS
#else
static void PolyPadded(Poly1305 *polyP, const u8 *dataP, u32 length)
{
    u32 r0 = polyP->r[0], r1 = polyP->r[1], r2 = polyP->r[2];
    u32 r3 = polyP->r[3];
    u32 s1 = r1 + (r1 >> 2), s2 = r2 + (r2 >> 2), s3 = r3 + (r3 >> 2);
    u32 h0 = polyP->h[0], h1 = polyP->h[1], h2 = polyP->h[2];
    u32 h3 = polyP->h[3], h4 = polyP->h[4];
    u32 aligned = ARMLET_ALIGNED(dataP);
    while (length != 0) {
        u32 t0, t1, t2, t3, d4;
        u64 d0, d1, d2, d3, f;
        if (length >= 16U) {
            if (aligned) {
                const AliasU32 *wordsP = (const AliasU32 *)dataP;
                t0 = wordsP[0]; t1 = wordsP[1]; t2 = wordsP[2]; t3 = wordsP[3];
            } else {
                t0 = LoadLittle32(dataP); t1 = LoadLittle32(dataP + 4);
                t2 = LoadLittle32(dataP + 8); t3 = LoadLittle32(dataP + 12);
            }
            dataP += 16;
            length -= 16U;
        } else {
            u8 block[16] __attribute__((aligned(4)));
            u32 index;
            for (index = 0; index < 16; index++)
                block[index] = index < length ? dataP[index] : 0;
            t0 = LoadLittle32(block); t1 = LoadLittle32(block + 4);
            t2 = LoadLittle32(block + 8); t3 = LoadLittle32(block + 12);
            length = 0;
        }
        /* Each padded block has an implicit 1 at bit 128. */
        f = (u64)h0 + t0; h0 = (u32)f;
        f = (u64)h1 + t1 + (f >> 32); h1 = (u32)f;
        f = (u64)h2 + t2 + (f >> 32); h2 = (u32)f;
        f = (u64)h3 + t3 + (f >> 32); h3 = (u32)f;
        h4 += 1U + (u32)(f >> 32);

        /* h4 <= 6 here, r < 2^28 per word and s < 5*2^26.
         * Each column including carry fits in 63 bits. */
        d0 = (u64)h0 * r0 + (u64)h1 * s3 + (u64)h2 * s2 + (u64)h3 * s1;
        d1 = (u64)h0 * r1 + (u64)h1 * r0 + (u64)h2 * s3 + (u64)h3 * s2 +
            (u64)h4 * s1 + (d0 >> 32);
        d2 = (u64)h0 * r2 + (u64)h1 * r1 + (u64)h2 * r0 + (u64)h3 * s3 +
            (u64)h4 * s2 + (d1 >> 32);
        d3 = (u64)h0 * r3 + (u64)h1 * r2 + (u64)h2 * r1 + (u64)h3 * r0 +
            (u64)h4 * s3 + (d2 >> 32);
        d4 = h4 * r0 + (u32)(d3 >> 32);

        /* d4 < 11*2^28, so 5*floor(d4/4) fits in a word.
         * Propagating the carry restores h4 <= 4. */
        f = (u64)(u32)d0 + ((d4 & ~3U) + (d4 >> 2)); h0 = (u32)f;
        f = (u64)(u32)d1 + (f >> 32); h1 = (u32)f;
        f = (u64)(u32)d2 + (f >> 32); h2 = (u32)f;
        f = (u64)(u32)d3 + (f >> 32); h3 = (u32)f;
        h4 = (d4 & 3U) + (u32)(f >> 32);
    }
    polyP->h[0] = h0; polyP->h[1] = h1; polyP->h[2] = h2;
    polyP->h[3] = h3; polyP->h[4] = h4;
}
#endif

/* The local tag and length blocks are aligned words. Store them in
 * little-endian order before exposing either block as a byte string. */
static __inline__ u32 PolyLittleWord(u32 value)
{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return __builtin_bswap32(value);
#else
    return value;
#endif
}

static void PolyFinish(Poly1305 *polyP, u32 *tagP)
{
    u32 h0 = polyP->h[0], h1 = polyP->h[1], h2 = polyP->h[2];
    u32 h3 = polyP->h[3], h4 = polyP->h[4];
    u32 mask;
    u64 f;

    /* h < 2p. If h + 5 carries past bit 129, subtract p by adding
     * five before truncating to the low 128 bits of the tag. */
    f = (u64)h0 + 5U;
    f = (u64)h1 + (f >> 32);
    f = (u64)h2 + (f >> 32);
    f = (u64)h3 + (f >> 32);
    mask = 0U - ((h4 + (u32)(f >> 32)) >> 2);
    f = (u64)h0 + polyP->pad[0] + (mask & 5U); h0 = (u32)f;
    f = (u64)h1 + polyP->pad[1] + (f >> 32); h1 = (u32)f;
    f = (u64)h2 + polyP->pad[2] + (f >> 32); h2 = (u32)f;
    f = (u64)h3 + polyP->pad[3] + (f >> 32); h3 = (u32)f;
    tagP[0] = PolyLittleWord(h0);
    tagP[1] = PolyLittleWord(h1);
    tagP[2] = PolyLittleWord(h2);
    tagP[3] = PolyLittleWord(h3);
}

#ifdef PALM_ARMLET_HOST_TEST
/* Exercise clamping and final reduction with keys chosen independently
 * of the ChaCha20 block function. The AEAD pads its last block with zeros. */
void PalmTlsArmletTestPolyPadded(const u32 *keyP, const u8 *dataP,
                                 u32 length, u8 *tagP)
{
    Poly1305 poly;
    u32 tag[4];
    PolyInit(&poly, keyP);
    PolyPadded(&poly, dataP, length);
    PolyFinish(&poly, tag);
    for (u32 i = 0; i < sizeof(tag); i++) tagP[i] = ((u8 *)tag)[i];
    ClearSecret(tag, sizeof(tag));
    ClearSecret(&poly, sizeof(poly));
}
#endif

/* The RFC 8439 AEAD tag over AAD and ciphertext. */
static void ChaChaPolyTag(const u32 *polyKeyP, const u8 *aadP,
                          u32 aadLength, const u8 *cipherP, u32 length,
                          u32 *tagP)
{
    Poly1305 poly;

    PolyInit(&poly, polyKeyP);
    PolyPadded(&poly, aadP, aadLength);
    PolyPadded(&poly, cipherP, length);
    /* The tag buffer is still free for the two 64-bit byte counts. */
    tagP[0] = PolyLittleWord(aadLength);
    tagP[1] = 0;
    tagP[2] = PolyLittleWord(length);
    tagP[3] = 0;
    PolyPadded(&poly, (const u8 *)tagP, 16);
    PolyFinish(&poly, tagP);
    ClearSecret(&poly, sizeof(poly));
}

/* Seals or opens one record. Opening checks the tag before decrypting, as
 * wolfSSL does, so a forged record leaves the output untouched. */
static u32 ChaChaPoly(volatile u8 *fieldsP)
{
    struct {
        u32 state[16], polyKey[16], tag[4];
    } work;
    u32 *state = work.state, *polyKey = work.polyKey, *tag = work.tag;
    u32 decrypt = fieldsP[PALM_TLS_ARMLET_CHACHA_DECRYPT_OFFSET];
    u32 length = Load32(fieldsP + PALM_TLS_ARMLET_CHACHA_LENGTH_OFFSET);
    u32 aadLength = Load32(fieldsP + PALM_TLS_ARMLET_CHACHA_AAD_LENGTH_OFFSET);
    const u8 *inputP = ARMLET_POINTER(
        Load32(fieldsP + PALM_TLS_ARMLET_CHACHA_INPUT_OFFSET));
    u8 *outputP = ARMLET_POINTER(
        Load32(fieldsP + PALM_TLS_ARMLET_CHACHA_OUTPUT_OFFSET));
    const u8 *aadP = ARMLET_POINTER(
        Load32(fieldsP + PALM_TLS_ARMLET_CHACHA_AAD_OFFSET));
    volatile u8 *tagFieldP = fieldsP + PALM_TLS_ARMLET_CHACHA_TAG_OFFSET;
    u32 index, difference = 0, status = PALM_TLS_ARMLET_SUCCESS;
    if (length > PALM_TLS_ARMLET_CHACHA_MAX_LENGTH ||
        aadLength > PALM_TLS_ARMLET_CHACHA_MAX_LENGTH) {
        ClearSecret(fieldsP + PALM_TLS_ARMLET_CHACHA_STATE_OFFSET, 64);
        return PALM_TLS_ARMLET_ERROR;
    }
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#endif
    for (index = 0; index < 16; index++)
        state[index] = Load32(fieldsP + PALM_TLS_ARMLET_CHACHA_STATE_OFFSET +
            index * 4U);
    ClearSecret(fieldsP + PALM_TLS_ARMLET_CHACHA_STATE_OFFSET, 64);
    state[12] = 0;
    ChaChaBlock(state, polyKey);
    if (decrypt) {
        ChaChaPolyTag(polyKey, aadP, aadLength, inputP, length, tag);
        if (ARMLET_ALIGNED(tagFieldP)) {
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#endif
            for (index = 0; index < 4; index++)
                difference |= tag[index] ^ ((const volatile AliasU32 *)tagFieldP)[index];
        } else {
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#endif
            for (index = 0; index < 16; index++)
                difference |= (u32)(((const u8 *)tag)[index] ^ tagFieldP[index]);
        }
        if (difference != 0) {
            status = PALM_TLS_ARMLET_AUTH_FAILED;
            goto cleanup;
        }
        ChaChaCrypt(state, inputP, outputP, length);
    } else {
        ChaChaCrypt(state, inputP, outputP, length);
        ChaChaPolyTag(polyKey, aadP, aadLength, outputP, length, tag);
        if (ARMLET_ALIGNED(tagFieldP)) {
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#endif
            for (index = 0; index < 4; index++)
                ((volatile AliasU32 *)tagFieldP)[index] = tag[index];
        } else {
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#endif
            for (index = 0; index < 16; index++) tagFieldP[index] = ((const u8 *)tag)[index];
        }
    }
cleanup:
    ClearSecret(&work, sizeof(work));
    return status;
}

static void FeCopy(Fe256 *destinationP, const Fe256 *sourceP)
{
    u32 index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++)
        destinationP->v[index] = sourceP->v[index];
}

static u32 FeIsZero(const Fe256 *valueP)
{
    u32 value = 0;
    u32 index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++) value |= valueP->v[index];
    return ((value | (0U - value)) >> 31) ^ 1U;
}

/* Subtract one limb and propagate its borrow to the next limb. */
static __inline__ __attribute__((always_inline)) u32 SubtractLimb(
    u32 left, u32 right, u32 *borrowP)
{
#if defined(__clang__)
    return __builtin_subc(left, right, *borrowP, borrowP);
#else
    u64 difference = (u64)left - right - *borrowP;
    *borrowP = (u32)(difference >> 63);
    return (u32)difference;
#endif
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* r4-r11 hold the left operand. Reuse its old pointer register
 * as the first of three load destinations. ptr and tmp are r1 and
 * r2 in either order, so tmp precedes r3 and r12 in the register
 * list. The loads preserve carry between groups. */
#define FE_ARM_LIMBS(ptr, tmp, first, next) \
    "ldmia " #ptr "!, {" #tmp ", r3, r12}\n\t" \
    #first " r4, r4, " #tmp "\n\t" \
    #next " r5, r5, r3\n\t" \
    #next " r6, r6, r12\n\t" \
    "ldmia " #ptr "!, {" #tmp ", r3, r12}\n\t" \
    #next " r7, r7, " #tmp "\n\t" \
    #next " r8, r8, r3\n\t" \
    #next " r9, r9, r12\n\t" \
    "ldmia " #ptr ", {r3, r12}\n\t" \
    #next " r10, r10, r3\n\t" \
    #next " r11, r11, r12\n\t"

/* Add p under the word mask in r2 and the bit mask in r3. */
#define FE_ARM_ADD_MASKED_P(last) \
    "adds r4, r4, r2\n\t" \
    "adcs r5, r5, r2\n\t" \
    "adcs r6, r6, r2\n\t" \
    "adcs r7, r7, #0\n\t" \
    "adcs r8, r8, #0\n\t" \
    "adcs r9, r9, #0\n\t" \
    "adcs r10, r10, r3\n\t" \
    #last " r11, r11, r2\n\t"

/* Subtract in registers, then add p under a mask from the last borrow.
 * The store follows all operand loads, including when pointers alias. */
__attribute__((naked, noinline))
static void FeSubtract(Fe256 *resultP, const Fe256 *leftP,
                       const Fe256 *rightP)
{
    __asm__ volatile(
        "push {r4-r11}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        FE_ARM_LIMBS(r2, r1, subs, sbcs)
        "sbc r2, r3, r3\n\t"
        "and r3, r2, #1\n\t"
        FE_ARM_ADD_MASKED_P(adc)
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11}\n\t"
        "bx lr\n\t"
    );
}
#else
static void FeSubtract(Fe256 *resultP, const Fe256 *leftP,
                       const Fe256 *rightP)
{
    Fe256 difference;
    u32 borrow = 0;
    u32 carry = 0;
    u32 index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++) {
        difference.v[index] = SubtractLimb(leftP->v[index], rightP->v[index], &borrow);
    }
    /* The difference is complete, so writing the correction directly
     * remains safe if the result aliases either input. */
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++) {
        u64 value = (u64)difference.v[index] +
            (kP.v[index] & (0U - (u32)borrow)) + carry;
        resultP->v[index] = (u32)value;
        carry = (u32)(value >> 32);
    }
}
#endif

#if !defined(__clang__) || !defined(__arm__) || defined(__thumb__)
/* Cancel a low limb using p = (B-1,B-1,B-1,0,0,0,1,B-1), B=2^32.
 * m=t[0] since -p^-1 mod B=1. m*(B-1)=(m<<32)-m; m*p[0]+m
 * has low limb zero and carry m. Emit the next seven limbs and return the
 * final carry. out may equal t (shifted result) or t+1 (in-place wide REDC).
 * Each sum is <= (B-1)^2 + 2*(B-1) = B^2-1. All steps and addresses are
 * fixed; no carry-dependent loop or branch is introduced. */
static __inline__ u32 FeCancelP256Digit(const u32 *t, u32 *out)
{
    u32 m = t[0];
    /* The carry into limbs 1 and 2 is m. For both prime limbs B-1,
     * m*(B-1) + m + t[i] is m*B + t[i]: copy the limb and keep the carry. */
    out[0] = t[1];
    out[1] = t[2];
    u64 value = (u64)t[3] + m;
    out[2] = (u32)value;
    value = (u64)t[4] + (value >> 32);
    out[3] = (u32)value;
    value = (u64)t[5] + (value >> 32);
    out[4] = (u32)value;
    value = (u64)m + t[6] + (value >> 32);
    out[5] = (u32)value;
    u64 product = ((u64)m << 32) - m;
    value = product + t[7] + (value >> 32);
    out[6] = (u32)value;
    return (u32)(value >> 32);
}

/* Reduce an intermediate below 2*p. Inline this step to keep the integrated
 * multiplier's last limbs in registers. */
static __inline__ __attribute__((always_inline)) void FeFinishProduct(
    Fe256 *resultP, const u32 *limbsP, u32 high)
{
    /* Compare with p from the high limbs down. The middle three limbs
     * of p are zero and the bottom three are all ones. */
    u32 lowerFull = (limbsP[0] & limbsP[1] & limbsP[2]) == 0xffffffffU;
    u32 middleNonzero = (limbsP[3] | limbsP[4] | limbsP[5]) != 0U;
    u32 reduce = (high != 0U) | ((limbsP[7] == 0xffffffffU) &
        ((limbsP[6] > 1U) | ((limbsP[6] == 1U) & (middleNonzero | lowerFull))));
    u32 mask = 0U - reduce;
    u32 borrow = 0;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 index = 0; index < 8U; index++) {
        resultP->v[index] = SubtractLimb(limbsP[index], kP.v[index] & mask, &borrow);
    }
}

#endif

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* Reduce r4-r12, least significant limb first. Start the comparison
 * with the three all-ones limbs of p. The accumulator is below
 * 2^256+p, so the high limb and the comparison carry cannot both be
 * one. The top prime limb is all ones, so its comparison propagates
 * carry only when the top input limb is also all ones. Subtract p
 * under the mask derived from the high limb plus comparison carry.
 * r1-r3 are scratch. */
#define FE_ARM_REDUCE \
    "and r1, r4, r5\n\t" \
    "and r1, r1, r6\n\t" \
    "cmn r1, #1\n\t" \
    "sbcs r1, r7, #0\n\t" \
    "sbcs r1, r8, #0\n\t" \
    "sbcs r1, r9, #0\n\t" \
    "sbcs r1, r10, #1\n\t" \
    "adcs r1, r11, #0\n\t" \
    "adc r2, r12, #0\n\t" \
    "rsb r1, r2, #0\n\t" \
    "subs r4, r4, r1\n\t" \
    "sbcs r5, r5, r1\n\t" \
    "sbcs r6, r6, r1\n\t" \
    "sbcs r7, r7, #0\n\t" \
    "sbcs r8, r8, #0\n\t" \
    "sbcs r9, r9, #0\n\t" \
    "sbcs r10, r10, r2\n\t" \
    "sbc r11, r11, r1\n\t"

/* Add both operands before the masked reduction and the final store. */
__attribute__((naked, noinline))
static void FeAdd(Fe256 *resultP, const Fe256 *leftP, const Fe256 *rightP)
{
    __asm__ volatile(
        "push {r4-r11}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        FE_ARM_LIMBS(r2, r1, adds, adcs)
        "mov r12, #0\n\t"
        "adc r12, r12, #0\n\t"
        FE_ARM_REDUCE
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11}\n\t"
        "bx lr\n\t"
    );
}

__attribute__((naked, noinline))
static void FeDouble(Fe256 *resultP, const Fe256 *valueP)
{
    __asm__ volatile(
        "push {r4-r11}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "adds r4, r4, r4\n\t"
        "adcs r5, r5, r5\n\t"
        "adcs r6, r6, r6\n\t"
        "adcs r7, r7, r7\n\t"
        "adcs r8, r8, r8\n\t"
        "adcs r9, r9, r9\n\t"
        "adcs r10, r10, r10\n\t"
        "adcs r11, r11, r11\n\t"
        "mov r12, #0\n\t"
        "adc r12, r12, #0\n\t"
        FE_ARM_REDUCE
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11}\n\t"
        "bx lr\n\t"
    );
}

/* For B = 2^32 and R = B^8, write the 512-bit input as H*R + L.
 * The prime is p = R - B^7 + B^6 + B^3 - 1.
 * Solve L + m*p = 0 mod R in three carry chains, using
 * m = L + m*B^3 + m*B^6 - m*B^7 mod R. The first chain computes
 * m3..m5 before using m3 and m4 to update the last two words.
 * Save the two addition carries in r12 and use the subtraction
 * borrow immediately. The quotient before adding H is
 * m - (m >> 32) + (m >> 64) + (m >> 160) + carries - borrow.
 * It fits in eight words since (L + m*p)/R is at most p. The first
 * difference is nonnegative even with the borrow (m=0 implies L=0).
 * r1 points to the writable product, r4-r11 hold L, and lr is zero.
 * Reuse the consumed low half for the two shifted copies of m.
 * Return the unreduced quotient in r4-r12 for FE_ARM_REDUCE. */
#define FE_MONT_WIDE \
    "adds r7, r7, r4\n\t" \
    "adcs r8, r8, r5\n\t" \
    "adcs r9, r9, r6\n\t" \
    "adcs r10, r10, r7\n\t" \
    "adcs r11, r11, r8\n\t" \
    "adc r12, lr, #0\n\t" \
    "adds r10, r10, r4\n\t" \
    "adcs r11, r11, r5\n\t" \
    "adc r12, r12, r12\n\t" \
    "subs r11, r11, r4\n\t" \
    "stmia r1, {r6-r11}\n\t" \
    /* Subtract m >> 32 and the borrow. */ \
    "sbcs r4, r4, r5\n\t" \
    "sbcs r5, r5, r6\n\t" \
    "sbcs r6, r6, r7\n\t" \
    "sbcs r7, r7, r8\n\t" \
    "sbcs r8, r8, r9\n\t" \
    "sbcs r9, r9, r10\n\t" \
    "sbcs r10, r10, r11\n\t" \
    "sbc r11, r11, #0\n\t" \
    /* Add m >> 64 and the second carry. */ \
    "lsrs r12, r12, #1\n\t" \
    "ldmia r1!, {r2, r3, lr}\n\t" \
    "adcs r4, r4, r2\n\t" \
    "adcs r5, r5, r3\n\t" \
    "adcs r6, r6, lr\n\t" \
    "ldmia r1, {r2, r3, lr}\n\t" \
    "adcs r7, r7, r2\n\t" \
    "adcs r8, r8, r3\n\t" \
    "adcs r9, r9, lr\n\t" \
    "adcs r10, r10, #0\n\t" \
    "adc r11, r11, #0\n\t" \
    /* Add m >> 160 and the first carry. */ \
    "lsrs r12, r12, #1\n\t" \
    "adcs r4, r4, r2\n\t" \
    "adcs r5, r5, r3\n\t" \
    "adcs r6, r6, lr\n\t" \
    "adcs r7, r7, #0\n\t" \
    "adcs r8, r8, #0\n\t" \
    "adcs r9, r9, #0\n\t" \
    "adcs r10, r10, #0\n\t" \
    "adc r11, r11, #0\n\t" \
    /* r1 advanced by three words. Add H, retaining bit 256. */ \
    "add r1, r1, #20\n\t" \
    "ldmia r1!, {r2, r3, lr}\n\t" \
    "adds r4, r4, r2\n\t" \
    "adcs r5, r5, r3\n\t" \
    "adcs r6, r6, lr\n\t" \
    "ldmia r1!, {r2, r3, lr}\n\t" \
    "adcs r7, r7, r2\n\t" \
    "adcs r8, r8, r3\n\t" \
    "adcs r9, r9, lr\n\t" \
    "ldmia r1, {r2, r3}\n\t" \
    "adcs r10, r10, r2\n\t" \
    "adcs r11, r11, r3\n\t" \
    "adc r12, r12, #0\n\t"

__attribute__((naked, noinline))
static void FeReduceWide(Fe256 *resultP, u32 *accumulatorP)
{
    __asm__ volatile(
        "push {r4-r11, lr}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "mov lr, #0\n\t"
        FE_MONT_WIDE
        FE_ARM_REDUCE
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11, lr}\n\t"
        "bx lr\n\t"
    );
}

/* Both operations finish reading their operands before the store, so
 * either input can alias the output. Erase all 64 scratch bytes as we
 * release the stack frame. */
#define FE_FINISH_PRODUCT \
    "mov r1, sp\n\t" \
    "ldr r0, [sp, #64]\n\t" \
    "ldmia r1, {r4-r11}\n\t" \
    FE_MONT_WIDE \
    FE_ARM_REDUCE \
    "stmia r0, {r4-r11}\n\t" \
    "mov r1, #0\n\t" \
    "mov r2, #0\n\t" \
    "mov r3, #0\n\t" \
    "mov r12, #0\n\t" \
    ".rept 4\n\t" \
    "stmia sp!, {r1-r3, r12}\n\t" \
    ".endr\n\t" \
    "pop {r0, r4-r11, lr}\n\t" \
    "bx lr\n\t"

/* Keep eight running product limbs in r4-r11. Each row consumes one
 * multiplier word, commits its low limb to the stack, and reuses that
 * register for the new top limb. Between the store and that final
 * product, t0 (r4-r11) can hold the middle word of each three-word
 * load. lr holds zero between products after the first row.
 * (B-1)^2 + 2*(B-1) = B^2-1, so every multiply-add fits in 64 bits. */
#define FE_PRODUCT_LIMB(word, src, high) \
    "adds " #word ", " #word ", r0\n\t" \
    "adc " #high ", lr, #0\n\t" \
    "umlal " #word ", " #high ", " #src ", r2\n\t"

#define FE_PRODUCT_ROW(offset, t0, t1, t2, t3, t4, t5, t6, t7) \
    "ldr r2, [sp, #(32 + " #offset ")]\n\t" \
    "sub r1, r1, #32\n\t" \
    "ldmia r1!, {r3, r12}\n\t" \
    "mov r0, #0\n\t" \
    "umlal " #t0 ", r0, r3, r2\n\t" \
    "str " #t0 ", [sp, #" #offset "]\n\t" \
    FE_PRODUCT_LIMB(t1, r12, r0) \
    "ldmia r1!, {r3, " #t0 ", r12}\n\t" \
    FE_PRODUCT_LIMB(t2, r3, r0) \
    FE_PRODUCT_LIMB(t3, t0, r0) \
    FE_PRODUCT_LIMB(t4, r12, r0) \
    "ldmia r1!, {r3, " #t0 ", r12}\n\t" \
    FE_PRODUCT_LIMB(t5, r3, r0) \
    FE_PRODUCT_LIMB(t6, t0, r0) \
    FE_PRODUCT_LIMB(t7, r12, t0)

__attribute__((naked, noinline))
static void FeMultiply(Fe256 *resultP, const Fe256 *leftP, const Fe256 *rightP)
{
    __asm__ volatile(
        "push {r0, r4-r11, lr}\n\t"
        /* Stage the multiplier in the unused high half of the product.
         * Each row then loads its word directly. The final store replaces
         * all eight words before the existing scratch wipe. */
        "ldmia r2, {r2-r9}\n\t"
        "push {r2-r9}\n\t"
        "sub sp, sp, #32\n\t"
        /* The first row has a single carry chain. Load four limbs
         * at a time before the running product fills the registers. */
        "ldmia r1!, {r3, r9-r11}\n\t"
        "umull r4, r5, r3, r2\n\t"
        "umull r0, r6, r9, r2\n\t"
        "str r4, [sp]\n\t"
        "adds r5, r5, r0\n\t"
        "umull r0, r7, r10, r2\n\t"
        "adcs r6, r6, r0\n\t"
        "umull r0, r8, r11, r2\n\t"
        "adcs r7, r7, r0\n\t"
        "ldmia r1!, {r3, r4, r12, lr}\n\t"
        "umull r0, r9, r3, r2\n\t"
        "adcs r8, r8, r0\n\t"
        "umull r0, r10, r4, r2\n\t"
        "adcs r9, r9, r0\n\t"
        "umull r0, r11, r12, r2\n\t"
        "adcs r10, r10, r0\n\t"
        "umull r0, r4, lr, r2\n\t"
        "adcs r11, r11, r0\n\t"
        "adc r4, r4, #0\n\t"
        "mov lr, #0\n\t"

        FE_PRODUCT_ROW(4, r5, r6, r7, r8, r9, r10, r11, r4)
        FE_PRODUCT_ROW(8, r6, r7, r8, r9, r10, r11, r4, r5)
        FE_PRODUCT_ROW(12, r7, r8, r9, r10, r11, r4, r5, r6)
        FE_PRODUCT_ROW(16, r8, r9, r10, r11, r4, r5, r6, r7)
        FE_PRODUCT_ROW(20, r9, r10, r11, r4, r5, r6, r7, r8)
        FE_PRODUCT_ROW(24, r10, r11, r4, r5, r6, r7, r8, r9)
        FE_PRODUCT_ROW(28, r11, r4, r5, r6, r7, r8, r9, r10)
        "add r1, sp, #32\n\t"
        "stmia r1, {r4-r11}\n\t"
        FE_FINISH_PRODUCT
    );
}
#undef FE_PRODUCT_ROW
#undef FE_PRODUCT_LIMB

/* Form the 28 off-diagonal products once. Each row finalizes two
 * low limbs. Recycle the preceding input register as the carry and
 * then as the next high limb. r12 is zero after storing limb 3. */
#define FE_SQUARE_FIRST(a, b, low, carry) \
    "mov " #carry ", #0\n\t" \
    "umlal " #low ", " #carry ", " #a ", " #b "\n\t"

#define FE_SQUARE_NEXT(a, b, low, carry) \
    "adds " #low ", " #low ", " #carry "\n\t" \
    "adc " #carry ", r12, #0\n\t" \
    "umlal " #low ", " #carry ", " #a ", " #b "\n\t"

/* UMULL preserves the carry from the preceding diagonal pair. */
#define FE_SQUARE_PAIR(src, low, high) \
    "umull r12, lr, " #src ", " #src "\n\t" \
    "adcs " #low ", " #low ", r12\n\t" \
    "adcs " #high ", " #high ", lr\n\t"

__attribute__((naked, noinline))
static void FeSquare(Fe256 *resultP, const Fe256 *valueP)
{
    __asm__ volatile(
        "push {r0, r4-r11, lr}\n\t"
        "sub sp, sp, #64\n\t"
        "ldmia r1, {r4-r11}\n\t"
        /* Commit the input pointer and limbs 1..2 together.
         * Row 0 leaves limbs 3..8 in r12, lr, r0..r3. */
        "umull r2, r3, r4, r5\n\t"
        "umull r0, r12, r4, r6\n\t"
        "adds r3, r3, r0\n\t"
        "stmia sp, {r1-r3}\n\t"
        "umull r3, lr, r4, r7\n\t"
        "adcs r12, r12, r3\n\t"
        "umull r3, r0, r4, r8\n\t"
        "adcs lr, lr, r3\n\t"
        "umull r3, r1, r4, r9\n\t"
        "adcs r0, r0, r3\n\t"
        "umull r3, r2, r4, r10\n\t"
        "adcs r1, r1, r3\n\t"
        "mov r3, #0\n\t"
        "umlal r2, r3, r4, r11\n\t"
        "adcs r2, r2, #0\n\t"
        "adc r3, r3, #0\n\t"

        FE_SQUARE_FIRST(r5, r6, r12, r4)
        "str r12, [sp, #12]\n\t"
        "mov r12, #0\n\t"
        FE_SQUARE_NEXT(r5, r7, lr, r4)
        FE_SQUARE_NEXT(r5, r8, r0, r4)
        FE_SQUARE_NEXT(r5, r9, r1, r4)
        FE_SQUARE_NEXT(r5, r10, r2, r4)
        FE_SQUARE_NEXT(r5, r11, r3, r4)
        "str lr, [sp, #16]\n\t"

        FE_SQUARE_FIRST(r6, r7, r0, r5)
        FE_SQUARE_NEXT(r6, r8, r1, r5)
        FE_SQUARE_NEXT(r6, r9, r2, r5)
        FE_SQUARE_NEXT(r6, r10, r3, r5)
        FE_SQUARE_NEXT(r6, r11, r4, r5)

        FE_SQUARE_FIRST(r7, r8, r2, r6)
        FE_SQUARE_NEXT(r7, r9, r3, r6)
        FE_SQUARE_NEXT(r7, r10, r4, r6)
        FE_SQUARE_NEXT(r7, r11, r5, r6)
        /* Save limbs 5..7. Leave lr pointing at the high half. */
        "add lr, sp, #20\n\t"
        "stmia lr!, {r0-r2}\n\t"

        FE_SQUARE_FIRST(r8, r9, r4, r7)
        FE_SQUARE_NEXT(r8, r10, r5, r7)
        FE_SQUARE_NEXT(r8, r11, r6, r7)
        FE_SQUARE_FIRST(r9, r10, r6, r8)
        FE_SQUARE_NEXT(r9, r11, r7, r8)
        /* r12 is already zero for the last multiply-accumulate. */
        "umlal r8, r12, r10, r11\n\t"

        /* Double limbs 8..14. Shifting out bit 31 of limb 7 also
         * supplies zero in r2 for the last carry. */
        "movs r2, r2, lsr #32\n\t"
        "adcs r3, r3, r3\n\t"
        "adcs r4, r4, r4\n\t"
        "adcs r5, r5, r5\n\t"
        "adcs r6, r6, r6\n\t"
        "adcs r7, r7, r7\n\t"
        "adcs r8, r8, r8\n\t"
        "adcs r9, r12, r12\n\t"
        "adc r10, r2, #0\n\t"
        "stmia lr, {r3-r10}\n\t"

        /* Double limbs 1..7. Limb 0 still holds the input pointer. */
        "ldmia sp, {r4-r11}\n\t"
        "ldmia r4, {r0-r3}\n\t"
        "adds r5, r5, r5\n\t"
        "adcs r6, r6, r6\n\t"
        "adcs r7, r7, r7\n\t"
        "adcs r8, r8, r8\n\t"
        "adcs r9, r9, r9\n\t"
        "adcs r10, r10, r10\n\t"
        "adc r11, r11, r11\n\t"

        /* Add all eight diagonal squares in one carry chain. */
        "umull r4, lr, r0, r0\n\t"
        "adds r5, r5, lr\n\t"
        FE_SQUARE_PAIR(r1, r6, r7)
        FE_SQUARE_PAIR(r2, r8, r9)
        FE_SQUARE_PAIR(r3, r10, r11)
        "ldr r0, [sp]\n\t"
        "add r0, r0, #16\n\t"
        "ldmia r0, {r0-r3}\n\t"
        "stmia sp, {r4-r11}\n\t"
        "add r12, sp, #32\n\t"
        "ldmia r12, {r4-r11}\n\t"
        FE_SQUARE_PAIR(r0, r4, r5)
        FE_SQUARE_PAIR(r1, r6, r7)
        FE_SQUARE_PAIR(r2, r8, r9)
        FE_SQUARE_PAIR(r3, r10, r11)
        "add r12, sp, #32\n\t"
        "stmia r12, {r4-r11}\n\t"
        "mov lr, #0\n\t"
        FE_FINISH_PRODUCT
    );
}

#undef FE_SQUARE_PAIR
#undef FE_SQUARE_NEXT
#undef FE_SQUARE_FIRST
#undef FE_FINISH_PRODUCT
#undef FE_MONT_WIDE

/* Shift limbs r4-r11 from high to low. The first shifter supplies
 * either zero or the carry above r11. */
#define P256_ARM_SHIFT_RIGHT(topShift) \
    "movs r11, r11, " topShift "\n\t" \
    "movs r10, r10, rrx\n\t" \
    "movs r9, r9, rrx\n\t" \
    "movs r8, r8, rrx\n\t" \
    "movs r7, r7, rrx\n\t" \
    "movs r6, r6, rrx\n\t" \
    "movs r5, r5, rrx\n\t" \
    "movs r4, r4, rrx\n\t"

/* For 3*x/2, add p to odd x before shifting, then add the original x
 * and reduce. Load both copies of x before storing for in-place calls. */
__attribute__((naked, noinline))
static void FeThreeHalves(Fe256 *resultP, const Fe256 *valueP)
{
    __asm__ volatile(
        "push {r4-r11}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "and r3, r4, #1\n\t"
        "rsb r2, r3, #0\n\t"
        FE_ARM_ADD_MASKED_P(adcs)
        P256_ARM_SHIFT_RIGHT("rrx")
        FE_ARM_LIMBS(r1, r2, adds, adcs)
        "mov r12, #0\n\t"
        "adc r12, r12, #0\n\t"
        FE_ARM_REDUCE
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11}\n\t"
        "bx lr\n\t"
    );
}

#undef FE_ARM_REDUCE
#else

static void FeAdd(Fe256 *resultP, const Fe256 *leftP, const Fe256 *rightP)
{
    Fe256 sum;
    u32 carry = 0;
    u32 index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++) {
        u64 value = (u64)leftP->v[index] + rightP->v[index] + carry;
        sum.v[index] = (u32)value;
        carry = (u32)(value >> 32);
    }
    FeFinishProduct(resultP, sum.v, carry);
}

/* Coarsely integrated operand-scanning Montgomery multiplication. P[0] is
 * 0xffffffff, therefore -P^-1 mod 2^32 is exactly one. */
static void FeMultiply(Fe256 *resultP, const Fe256 *leftP,
                       const Fe256 *rightP)
{
    u32 t[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    u32 outer;
    /* Unroll all eight outer rounds. This keeps the multiplicand limbs in
     * registers instead of reloading them from the stack each round. */
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (outer = 0; outer < 8; outer++) {
        /* A limb product plus two limb addends fits in 64 bits. Only its
         * high word carries to the next digit. */
        u32 carry = 0;
        u64 top;
        u32 inner;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (inner = 0; inner < 8; inner++) {
            u64 value = (u64)leftP->v[inner] * rightP->v[outer] +
                        t[inner] + carry;
            t[inner] = (u32)value;
            carry = (u32)(value >> 32);
        }
        top = (u64)t[8] + carry;
        t[8] = (u32)top;
        carry = FeCancelP256Digit(t, t);
        {
            u64 value = (u64)t[8] + carry;
            t[7] = (u32)value;
            t[8] = (u32)((top >> 32) + (value >> 32));
        }
    }
    FeFinishProduct(resultP, t, t[8]);
}

/* For a canonical x, 2*x needs one subtraction exactly when x >= (p+1)/2.
 * Compare the high limbs against that threshold, whose low 95 bits are zero.
 * Subtract p modulo 2^256 by adding 2^256-p (kR). Read each input limb
 * before storing so in-place doubling works. */
static void FeDouble(Fe256 *resultP, const Fe256 *valueP)
{
    const u32 highBit = 0x80000000U;
    u32 top = valueP->v[7];
    u32 next = valueP->v[6];
    u32 middle = valueP->v[5];
    u32 lower = valueP->v[4] | valueP->v[3] | (valueP->v[2] >> 31);
    u32 middleAtLeast = (middle >> 31) &
        (((middle & (highBit - 1U)) | lower) != 0U);
    u32 subtract = (top >> 31) | ((top == highBit - 1U) &
        ((next > highBit) | ((next == highBit) & middleAtLeast)));
    u32 mask = 0U - subtract;
    u32 previous = 0, carry = 0;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 i = 0; i < 8; i++) {
        u32 limb = valueP->v[i];
        u32 word = (limb << 1) | previous;
        u64 sum = (u64)word + (kR.v[i] & mask) + carry;
        resultP->v[i] = (u32)sum;
        carry = (u32)(sum >> 32);
        previous = limb >> 31;
    }
}

/* Montgomery-reduce a 512-bit value. P[0] is -1, so the reduction digit is
 * the low accumulator limb without an additional multiplication. */
static void FeReduceWide(Fe256 *resultP, u32 *accumulatorP)
{
    u32 pending = 0;
    /* The carry beyond limb i+8 is untouched by the next digit
     * cancellation. Add it when the next round reaches that limb. */
    for (u32 i = 0; i < 8U; i++) {
        u32 carry = FeCancelP256Digit(accumulatorP + i, accumulatorP + i + 1U);
        u64 sum = (u64)accumulatorP[i + 8U] + carry + pending;
        accumulatorP[i + 8U] = (u32)sum;
        pending = (u32)(sum >> 32);
    }
    FeFinishProduct(resultP, accumulatorP + 8U, pending);
}

/* Compute 3*x/2 in the field. Add p to 3*x when x is odd, then
 * assemble the shifted integer and reduce it. It is below 2*p. */
static void FeThreeHalves(Fe256 *resultP, const Fe256 *valueP)
{
    Fe256 scaled;
    u32 mask = 0U - (valueP->v[0] & 1U);
    u64 sum = 3U * (u64)valueP->v[0] + (kP.v[0] & mask);
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 i = 1; i < 8U; i++) {
        u32 word = (u32)sum;
        sum = 3U * (u64)valueP->v[i] + (kP.v[i] & mask) + (sum >> 32);
        scaled.v[i - 1U] = (word >> 1) | ((u32)sum << 31);
    }
    scaled.v[7] = (u32)(sum >> 1);
    FeFinishProduct(resultP, scaled.v, (u32)(sum >> 33));
}

/* The integrated product accepts equal inputs and in-place output: it
 * consumes all input limbs before writing resultP. Keep one field product
 * implementation for both multiplication and squaring. */
static void FeSquare(Fe256 *resultP, const Fe256 *valueP)
{
    FeMultiply(resultP, valueP, valueP);
}
#endif

static void PointCopy(Point256 *destinationP, const Point256 *sourceP)
{
    FeCopy(&destinationP->x, &sourceP->x);
    FeCopy(&destinationP->y, &sourceP->y);
    FeCopy(&destinationP->z, &sourceP->z);
}

static void PointSetInfinity(Point256 *pointP)
{
    u32 index;
    FeCopy(&pointP->x, &kOne);
    FeCopy(&pointP->y, &kOne);
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++) pointP->z.v[index] = 0;
}

static u32 FeEqual(const Fe256 *leftP, const Fe256 *rightP)
{
    u32 difference = 0;
    u32 index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++)
        difference |= leftP->v[index] ^ rightP->v[index];
    return ((difference | (0U - difference)) >> 31) ^ 1U;
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* Subtract 2*y as a 257-bit integer. The difference is in
 * (-2*p, p), so two masked corrections produce a canonical field value. */
#define FE_ARM_SUBTRACT_SHIFTED(op, word, offset) \
    "ldr r3, [r2, #" #offset "]\n\t" \
    "orr r1, r12, r3, lsl #1\n\t" \
    "mov r12, r3, lsr #31\n\t" \
    #op " " #word ", " #word ", r1\n\t"

#define FE_ARM_RESTORE_P(last) \
    "mov r2, r12, asr #31\n\t" \
    "and r3, r2, #1\n\t" \
    FE_ARM_ADD_MASKED_P(last)

__attribute__((naked, noinline))
static void FeSubtractTwice(Fe256 *resultP, const Fe256 *leftP,
                            const Fe256 *rightP)
{
    __asm__ volatile(
        "push {r4-r11}\n\t"
        "ldmia r1, {r4-r11}\n\t"
        "mov r12, #0\n\t"
        FE_ARM_SUBTRACT_SHIFTED(subs, r4, 0)
        FE_ARM_SUBTRACT_SHIFTED(sbcs, r5, 4)
        FE_ARM_SUBTRACT_SHIFTED(sbcs, r6, 8)
        FE_ARM_SUBTRACT_SHIFTED(sbcs, r7, 12)
        FE_ARM_SUBTRACT_SHIFTED(sbcs, r8, 16)
        FE_ARM_SUBTRACT_SHIFTED(sbcs, r9, 20)
        FE_ARM_SUBTRACT_SHIFTED(sbcs, r10, 24)
        FE_ARM_SUBTRACT_SHIFTED(sbcs, r11, 28)
        "rsc r12, r12, #0\n\t"
        FE_ARM_RESTORE_P(adcs)
        "adc r12, r12, #0\n\t"
        FE_ARM_RESTORE_P(adc)
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11}\n\t"
        "bx lr\n\t"
    );
}

/* Keep the negative coordinate in registers, including the same
 * borrow correction as FeSubtract(0, y). Both loads of y and the
 * final store are unconditional. Only register moves use the mask. */
__attribute__((naked, noinline))
static void ConditionalNegateY(Fe256 *yP, u32 mask)
{
    __asm__ volatile(
        "push {r4-r11}\n\t"
        "ldmia r0, {r4-r11}\n\t"
        "rsbs r4, r4, #0\n\t"
        ".irp reg, r5,r6,r7,r8,r9,r10,r11\n\t"
        "rscs \\reg, \\reg, #0\n\t"
        ".endr\n\t"
        "sbc r2, r3, r3\n\t"
        "and r3, r2, #1\n\t"
        FE_ARM_ADD_MASKED_P(adc)
        "cmp r1, #0\n\t"
        "ldmia r0!, {r1-r3, r12}\n\t"
        "moveq r4, r1\n\t"
        "moveq r5, r2\n\t"
        "moveq r6, r3\n\t"
        "moveq r7, r12\n\t"
        "ldmia r0, {r1-r3, r12}\n\t"
        "moveq r8, r1\n\t"
        "moveq r9, r2\n\t"
        "moveq r10, r3\n\t"
        "moveq r11, r12\n\t"
        "sub r0, r0, #16\n\t"
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11}\n\t"
        "bx lr\n\t"
    );
}

#undef FE_ARM_LIMBS
#undef FE_ARM_RESTORE_P
#undef FE_ARM_ADD_MASKED_P
#undef FE_ARM_SUBTRACT_SHIFTED

#else
static void ConditionalNegateY(Fe256 *yP, u32 mask)
{
    Fe256 negative;
    FeSubtract(&negative, &kZero, yP);
    for (u32 i = 0; i < 8U; i++)
        yP->v[i] ^= (negative.v[i] ^ yP->v[i]) & mask;
}

static void FeSubtractTwice(Fe256 *resultP, const Fe256 *leftP,
                            const Fe256 *rightP)
{
    Fe256 doubled;
    FeDouble(&doubled, rightP);
    FeSubtract(resultP, leftP, &doubled);
}

#endif

/* Jacobian doubling for y^2 = x^3 - 3x + b, scaled by 1/2 in Z.
 * With alpha = 3*(X^2 - Z^4)/2 and beta = X*Y^2, the outputs are
 * alpha^2 - 2*beta, alpha*(beta - X') - Y^4, and Y*Z.
 * Each input coordinate is consumed before writing its output. */
static void PointDouble(Point256 *resultP, const Point256 *pointP)
{
    Fe256 delta, gamma, beta, alpha, temporary1, temporary2;
    FeSquare(&delta, &pointP->z);
    FeSquare(&gamma, &pointP->y);
    FeMultiply(&beta, &pointP->x, &gamma);
    FeSubtract(&temporary1, &pointP->x, &delta);
    FeAdd(&temporary2, &pointP->x, &delta);
    FeMultiply(&alpha, &temporary1, &temporary2);
    FeThreeHalves(&alpha, &alpha);
    FeSquare(&resultP->x, &alpha);
    FeSubtractTwice(&resultP->x, &resultP->x, &beta);
    FeMultiply(&resultP->z, &pointP->y, &pointP->z);
    FeSubtract(&temporary1, &beta, &resultP->x);
    FeMultiply(&resultP->y, &alpha, &temporary1);
    FeSquare(&temporary1, &gamma);
    FeSubtract(&resultP->y, &resultP->y, &temporary1);
}

/* Unscaled mixed addition (madd-2004-hmv). For distinct finite
 * inputs this is the sum. The output may overwrite the accumulator. */
static void PointAddMixedRaw(Point256 *resultP, const Point256 *pointP,
                             const Fe256 *affineXP, const Fe256 *affineYP)
{
    Fe256 zSquared, u2, s2, h, hh, hhh, r, v, temporary;
    FeSquare(&zSquared, &pointP->z);
    FeMultiply(&u2, affineXP, &zSquared);
    FeMultiply(&temporary, &pointP->z, &zSquared);
    FeMultiply(&s2, affineYP, &temporary);
    FeSubtract(&h, &u2, &pointP->x);
    FeSubtract(&r, &s2, &pointP->y);
    FeSquare(&hh, &h);
    FeMultiply(&hhh, &h, &hh);
    FeMultiply(&v, &pointP->x, &hh);
    FeSquare(&resultP->x, &r);
    FeSubtract(&resultP->x, &resultP->x, &hhh);
    FeSubtractTwice(&resultP->x, &resultP->x, &v);
    FeSubtract(&temporary, &v, &resultP->x);
    FeMultiply(&s2, &r, &temporary);
    FeMultiply(&temporary, &pointP->y, &hhh);
    FeSubtract(&resultP->y, &s2, &temporary);
    FeMultiply(&resultP->z, &pointP->z, &h);
}

/* Add public Jacobian points using the right operand's cached Z powers.
 * With scaledP, also return the left operand at the result's Z. Return
 * zero on exceptional inputs in that mode so the caller can fall back. */
static u32 PointAddPrepared(Point256 *resultP, const Point256 *leftP,
                           const Point256 *rightP, const Fe256 *rightZ2P,
                           const Fe256 *rightZ3P, u32 negate, Point256 *scaledP)
{
    Fe256 z1z1, u1, u2, s1, s2, h, hh, hhh, r, v, temporary;
    if (FeIsZero(&leftP->z)) {
        if (scaledP)
            return 0;
        PointCopy(resultP, rightP);
        if (negate) FeSubtract(&resultP->y, &kZero, &resultP->y);
        return 1;
    }
    if (FeIsZero(&rightP->z)) {
        if (scaledP)
            return 0;
        PointCopy(resultP, leftP);
        return 1;
    }
    FeSquare(&z1z1, &leftP->z);
    FeMultiply(&u1, &leftP->x, rightZ2P);
    FeMultiply(&u2, &rightP->x, &z1z1);
    FeMultiply(&s1, &leftP->y, rightZ3P);
    FeMultiply(&temporary, &leftP->z, &z1z1);
    FeMultiply(&s2, &rightP->y, &temporary);
    if (negate) FeSubtract(&s2, &kZero, &s2);
    FeSubtract(&h, &u2, &u1);
    FeSubtract(&r, &s2, &s1);
    if (FeIsZero(&h)) {
        if (scaledP)
            return 0;
        if (FeIsZero(&r))
            PointDouble(resultP, leftP);
        else
            PointSetInfinity(resultP);
        return 1;
    }
    /* Use the unscaled Jacobian formula: H = U2 - U1, R = S2 - S1. */
    FeSquare(&hh, &h);
    FeMultiply(&hhh, &h, &hh);
    FeMultiply(&v, &u1, &hh);
    FeSquare(&resultP->x, &r);
    FeSubtract(&resultP->x, &resultP->x, &hhh);
    FeSubtractTwice(&resultP->x, &resultP->x, &v);
    FeSubtract(&temporary, &v, &resultP->x);
    FeMultiply(&resultP->y, &r, &temporary);
    FeMultiply(&temporary, &s1, &hhh);
    FeSubtract(&resultP->y, &resultP->y, &temporary);
    if (scaledP) {
        FeCopy(&scaledP->x, &v);
        FeCopy(&scaledP->y, &temporary);
    }
    FeMultiply(&temporary, &leftP->z, &rightP->z);
    FeMultiply(&resultP->z, &temporary, &h);
    if (scaledP)
        FeCopy(&scaledP->z, &resultP->z);
    return 1;
}

static void PointAddPublic(Point256 *resultP, const Point256 *leftP,
                           const Point256 *rightP, const Fe256 *rightZ2P,
                           const Fe256 *rightZ3P, u32 negate)
{
    PointAddPrepared(resultP, leftP, rightP, rightZ2P, rightZ3P, negate, 0);
}

/* Mixed addition uses an affine right operand. As with the Jacobian
 * variant, the caller can request the left operand at the result's Z. */
static u32 PointAddMixedPrepared(Point256 *resultP, const Point256 *pointP,
                                const Fe256 *affineXP, const Fe256 *affineYP, Point256 *scaledP)
{
    Fe256 zSquared, u2, s2, h, hh, hhh, r, v, temporary;
    if (FeIsZero(&pointP->z)) {
        if (scaledP)
            return 0;
        FeCopy(&resultP->x, affineXP);
        FeCopy(&resultP->y, affineYP);
        FeCopy(&resultP->z, &kR);
        return 1;
    }
    FeSquare(&zSquared, &pointP->z);
    FeMultiply(&u2, affineXP, &zSquared);
    FeMultiply(&temporary, &pointP->z, &zSquared);
    FeMultiply(&s2, affineYP, &temporary);
    FeSubtract(&h, &u2, &pointP->x);
    FeSubtract(&r, &s2, &pointP->y);
    if (FeIsZero(&h)) {
        if (scaledP)
            return 0;
        if (FeIsZero(&r))
            PointDouble(resultP, pointP);
        else
            PointSetInfinity(resultP);
        return 1;
    }
    FeSquare(&hh, &h);
    FeMultiply(&hhh, &h, &hh);
    FeMultiply(&v, &pointP->x, &hh);
    FeSquare(&resultP->x, &r);
    FeSubtract(&resultP->x, &resultP->x, &hhh);
    FeSubtractTwice(&resultP->x, &resultP->x, &v);
    FeSubtract(&temporary, &v, &resultP->x);
    FeMultiply(&s2, &r, &temporary);
    FeMultiply(&temporary, &pointP->y, &hhh);
    FeSubtract(&resultP->y, &s2, &temporary);
    FeMultiply(&resultP->z, &pointP->z, &h);
    if (scaledP) {
        FeCopy(&scaledP->x, &v);
        FeCopy(&scaledP->y, &temporary);
        FeCopy(&scaledP->z, &resultP->z);
    }
    return 1;
}

#include "../src/p256_inverse.inc"

static void FeReadBigEndian(Fe256 *resultP, const volatile u8 *bytesP)
{
    Fe256 normal;
    u32 limb;
    for (limb = 0; limb < 8; limb++) {
        u32 offset = 32 - (limb + 1) * 4;
        normal.v[limb] = ((u32)bytesP[offset] << 24) |
            ((u32)bytesP[offset + 1] << 16) |
            ((u32)bytesP[offset + 2] << 8) | bytesP[offset + 3];
    }
    FeMultiply(resultP, &normal, &kR2);
}

static void FeReadRawBigEndian(Fe256 *resultP, const volatile u8 *bytesP)
{
    u32 limb;
    for (limb = 0; limb < 8; limb++) {
        u32 offset = 32 - (limb + 1) * 4;
        resultP->v[limb] = ((u32)bytesP[offset] << 24) |
            ((u32)bytesP[offset + 1] << 16) |
            ((u32)bytesP[offset + 2] << 8) | bytesP[offset + 3];
    }
}

/* Write the field element limbs in big-endian order. The caller chooses
 * the representation appropriate to the ARMlet operation. */
static void FeWriteRawBigEndian(volatile u8 *bytesP, const Fe256 *valueP)
{
    u32 limb;
    for (limb = 0; limb < 8; limb++) {
        u32 offset = 32 - (limb + 1) * 4;
        u32 value = valueP->v[limb];
        bytesP[offset] = (u8)(value >> 24);
        bytesP[offset + 1] = (u8)(value >> 16);
        bytesP[offset + 2] = (u8)(value >> 8);
        bytesP[offset + 3] = (u8)value;
    }
}

#ifdef PALM_ARMLET_HOST_TEST
/* Independent big-integer oracle tests exercise inversion directly. This
 * symbol and its conversion overhead are absent from the shipped ARMlet. */
void PalmTlsArmletTestInverse(const u8 *inputP, u8 *outputP)
{
    Fe256 value, inverse;
    FeReadBigEndian(&value, inputP);
    FeInverse(&inverse, &value);
    FeMultiply(&inverse, &inverse, &kOne);
    FeWriteRawBigEndian(outputP, &inverse);
}
#endif

#ifdef PALM_ARMLET_HOST_TEST
/* Preserve the raw input so tests can hit the exact reduction thresholds. */
void PalmTlsArmletTestDoublingField(const u8 *inputP, u8 *outputP,
                                       u32 slope, u32 inPlace)
{
    Fe256 value, scaled;
    Fe256 *resultP = inPlace ? &value : &scaled;
    FeReadRawBigEndian(&value, inputP);
    if (slope)
        FeThreeHalves(resultP, &value);
    else
        FeDouble(resultP, &value);
    FeWriteRawBigEndian(outputP, resultP);
}
#endif

/* One row for each odd multiple from Q through 31Q. */
#define P256_WINDOW_ROWS 16U

/* Both private scans read all rows and use only conditional register
 * moves for selection. Keep the public end pointer on the stack, so
 * r3 joins the other scratch registers for two four-word loads.
 * The stride and row count are fixed by the two table layouts. */
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
_Static_assert(P256_COMB_DIGITS == 32 && P256_WINDOW_ROWS == 16 &&
               sizeof(Affine256) == 64 && sizeof(Point256) == 96 &&
               sizeof(Fe256) == 32, "P-256 coordinate scan layout");

#define SCAN_COORDINATE(skip) \
    ".rept 8\n\t" \
    "subs r2, r2, #1\n\t" \
    "ldmia r1!, {r0, r3, r12, lr}\n\t" \
    "moveq r4, r0\n\t" \
    "moveq r5, r3\n\t" \
    "moveq r6, r12\n\t" \
    "moveq r7, lr\n\t" \
    "ldmia r1!, {r0, r3, r12, lr}\n\t" \
    "moveq r8, r0\n\t" \
    "moveq r9, r3\n\t" \
    "moveq r10, r12\n\t" \
    "moveq r11, lr\n\t" \
    "add r1, r1, #" #skip "\n\t" \
    ".endr\n\t" \
    "ldr r3, [sp, #4]\n\t" \
    "cmp r1, r3\n\t"

__attribute__((naked, noinline))
static void SelectPrivateCoordinate(Fe256 *resultP, const volatile Fe256 *firstP,
                                    u32 selection, u32 stride)
{
    __asm__ volatile(
        "cmp r3, #64\n\t"
        "addeq r3, r1, #(32 * 64)\n\t"
        "addne r3, r1, #(16 * 96)\n\t"
        "push {r0, r3-r11, lr}\n\t"
        "add r2, r2, #1\n\t"
        "bne 2f\n\t"
        "1:\n\t"
        SCAN_COORDINATE(32)
        "bne 1b\n\t"
        "b 3f\n\t"
        "2:\n\t"
        SCAN_COORDINATE(64)
        "bne 2b\n\t"
        "3:\n\t"
        "ldr r0, [sp], #8\n\t"
        "stmia r0, {r4-r11}\n\t"
        "pop {r4-r11, lr}\n\t"
        "bx lr\n\t"
    );
}

#undef SCAN_COORDINATE
#else
static u32 EqualSmall(u32 left, u32 right)
{
    u32 difference = left ^ right;
    return ((difference | (0U - difference)) >> 31) ^ 1U;
}
#endif

/* Read every row in order. The coordinate selector is public. */
static void SelectGeneratorCoordinate(Fe256 *resultP,
                                      const volatile Affine256 *tableP,
                                      u32 digit, u32 y)
{
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    const volatile Fe256 *firstP = y ? &tableP[0].y : &tableP[0].x;
    SelectPrivateCoordinate(resultP, firstP, digit, sizeof(Affine256));
#else
    Fe256 selected = {{0}};
    for (u32 index = 0; index < P256_COMB_DIGITS; index++) {
        u32 mask = 0U - EqualSmall(index, digit);
        const volatile Fe256 *coordP = y ? &tableP[index].y : &tableP[index].x;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (u32 limb = 0; limb < 8U; limb++)
            selected.v[limb] |= coordP->v[limb] & mask;
    }
    FeCopy(resultP, &selected);
#endif
}

/* Scan the same rows regardless of the secret digit. Keep one coordinate
 * in registers at a time and use volatile loads to read every row. */
static void SelectWindowCoordinate(Fe256 *resultP,
                                   const volatile Point256 *tableP,
                                   u32 selection, u32 y)
{
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    const volatile Fe256 *firstP = y ? &tableP[0].y : &tableP[0].x;
    SelectPrivateCoordinate(resultP, firstP, selection, sizeof(Point256));
#else
    Fe256 selected = {{0}};
    for (u32 index = 0; index < P256_WINDOW_ROWS; index++) {
        u32 mask = 0U - EqualSmall(index, selection);
        const volatile Fe256 *coordP = y ? &tableP[index].y : &tableP[index].x;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (u32 limb = 0; limb < 8U; limb++)
            selected.v[limb] |= coordP->v[limb] & mask;
    }
    FeCopy(resultP, &selected);
#endif
}

static void ReduceP256Scalar(Order256 *resultP, const volatile u8 *scalarP);

/* The caller owns the point and can reuse it as affine scratch space. */
static u32 P256WritePoint(Point256 *resultP, volatile u8 *outputP, u32 map)
{
    if (FeIsZero(&resultP->z)) return PALM_TLS_ARMLET_ERROR;
    if (map != 0U) {
        Fe256 inverseZ, inverseZ2;
        FeInverse(&inverseZ, &resultP->z);
        FeSquare(&inverseZ2, &inverseZ);
        /* Convert Z^-2 once. Products of one normal operand and one
         * Montgomery operand are normal, including Z^-3 and both outputs. */
        FeMultiply(&inverseZ2, &inverseZ2, &kOne);
        FeMultiply(&inverseZ, &inverseZ2, &inverseZ);
        FeMultiply(&resultP->x, &resultP->x, &inverseZ2);
        FeMultiply(&resultP->y, &resultP->y, &inverseZ);
    }
    FeWriteRawBigEndian(outputP, &resultP->x);
    FeWriteRawBigEndian(outputP + 32, &resultP->y);
    if (map == 0U)
        FeWriteRawBigEndian(outputP + 64, &resultP->z);
    return PALM_TLS_ARMLET_SUCCESS;
}

static u32 BuildOddWindow(Point256 *tableP);
static u32 MakeOddScalar(Order256 *resultP, const Order256 *scalarP);

/* For odd K, let A_i = (K >> (5*i)) | 1. A_51 is always 1 and
 * A_i = 32*A_(i+1) + d_i with odd d_i in [-31,31]. The four bits
 * starting at 5*i+1 give the row, complemented if bit 5*i+5 is clear.
 * All offsets and the cross-word test depend only on the window. */
static void SelectOddMultiple(Affine256 *selectedP, const Point256 *tableP,
                              const Order256 *scalarP, u32 window)
{
    u32 bit = 5U * window + 1U;
    u32 shift = bit & 31U;
    u32 bits = scalarP->v[bit >> 5] >> shift;
    if (shift > 27U)
        bits |= scalarP->v[(bit >> 5) + 1U] << (32U - shift);
    u32 negative = ((bits >> 4) & 1U) - 1U;
    u32 row = (bits ^ negative) & (P256_WINDOW_ROWS - 1U);
    SelectWindowCoordinate(&selectedP->x, tableP, row, 0U);
    SelectWindowCoordinate(&selectedP->y, tableP, row, 1U);
    ConditionalNegateY(&selectedP->y, negative);
}

/* Keep the general-point table off the generator path's stack. */
static __attribute__((noinline)) u32 P256MultiplyGeneralPoint(
    const volatile u8 *scalarP, const volatile u8 *inputP,
    volatile u8 *outputP, u32 map)
{
    Point256 table[P256_WINDOW_ROWS], result;
    Order256 scalar;
    Affine256 selected;
    FeReadBigEndian(&table[0].x, inputP);
    FeReadBigEndian(&table[0].y, inputP + 32);
    FeCopy(&table[0].z, &kR);
    if (!BuildOddWindow(table))
        return PALM_TLS_ARMLET_ERROR;
    ReduceP256Scalar(&scalar, scalarP);
    u32 negate = MakeOddScalar(&scalar, &scalar);
    PointCopy(&result, &table[0]);
    /* Before addition, 32*A is positive and larger than |d|. Only the
     * last window can reach n. Equality modulo n would need 32*A=n+d.
     * Since A is odd and n=17 mod 64, d must be 15, giving K=n+30>n.
     * Opposites occur only at K=n, producing the required infinity. */
    for (int window = 50; window >= 0; window--) {
        for (u32 i = 0; i < 5U; i++)
            PointDouble(&result, &result);
        SelectOddMultiple(&selected, table, &scalar, (u32)window);
        PointAddMixedRaw(&result, &result, &selected.x, &selected.y);
    }
    ConditionalNegateY(&result.y, negate);
    ClearSecret(&selected, sizeof(selected));
    ClearSecret(&scalar, sizeof(scalar));
    return P256WritePoint(&result, outputP, map);
}

/* For odd K, use signs on all 264 powers of two. The top sign is
 * positive and sign i below it is positive iff bit i+1 of K is set.
 * Their sum is 2^263 - (2^263 - 1) + 2*floor(K/2) = K. */
_Static_assert(P256_COMB_TABLES == 4 && P256_COMB_WIDTH == 6 &&
               P256_COMB_WINDOWS == 11 && P256_COMB_DIGITS == 32,
               "signed comb layout and exceptional-point bounds");

static void SelectGeneratorComb(Affine256 *selectedP, const Order256 *oddP,
                                u32 table, u32 window)
{
    u32 digit = 0;
    for (u32 i = 0; i < P256_COMB_WIDTH; i++) {
        u32 tooth = i * P256_COMB_TABLES + table;
        u32 bit = 1U + window + tooth * P256_COMB_WINDOWS;
        u32 positive = bit < 256U ? (oddP->v[bit >> 5] >> (bit & 31U)) & 1U :
                                   (bit == 264U);
        digit |= positive << i;
    }
    /* Store only positive top teeth. Reverse all signs for a negative
     * top tooth, then negate the selected point. Always scan all rows. */
    u32 negative = (digit >> (P256_COMB_WIDTH - 1U)) - 1U;
    u32 row = (digit ^ negative) & (P256_COMB_DIGITS - 1U);
    SelectGeneratorCoordinate(&selectedP->x, kGeneratorComb[table], row, 0U);
    SelectGeneratorCoordinate(&selectedP->y, kGeneratorComb[table], row, 1U);
    ConditionalNegateY(&selectedP->y, negative);
}

static u32 P256MultiplyGenerator(const Order256 *scalarP,
                                 volatile u8 *outputP, u32 map)
{
    Point256 result;
    Affine256 selected;
    Order256 odd;
    u32 negate = MakeOddScalar(&odd, scalarP);
#ifdef PALM_ARMLET_HOST_TEST
    PalmTlsArmletFixedBaseCalls++;
#endif
    /* For accumulator A and digit D, A +/- D retains the positive
     * leading term. In window 10 both sums are below 2^254. At w=1..9
     * the signs 263 down to 254+w already sum to 2^254 after scaling
     * by 2^-w. Lower terms total less than 2^254 in magnitude. At w=0
     * both sums are below 2^256 and even until table 0.
     * Finally A+D=K. If A-D=n, flipping the last six signs would give
     * K>n since the highest flipped bit (221) of n is zero. Only K=n
     * can produce infinity, at the final addition for scalar zero. */
    for (int window = P256_COMB_WINDOWS - 1; window >= 0; window--) {
        if (window != (int)P256_COMB_WINDOWS - 1)
            PointDouble(&result, &result);
        for (int table = P256_COMB_TABLES - 1; table >= 0; table--) {
            SelectGeneratorComb(&selected, &odd, (u32)table, (u32)window);
            if (window == (int)P256_COMB_WINDOWS - 1 &&
                table == (int)P256_COMB_TABLES - 1) {
                FeCopy(&result.x, &selected.x);
                FeCopy(&result.y, &selected.y);
                FeCopy(&result.z, &kR);
            } else {
                PointAddMixedRaw(&result, &result, &selected.x, &selected.y);
            }
        }
    }
    ConditionalNegateY(&result.y, negate);
    ClearSecret(&selected, sizeof(selected));
    ClearSecret(&odd, sizeof(odd));
    return P256WritePoint(&result, outputP, map);
}

static u32 P256Multiply(const volatile u8 *scalarP,
                        const volatile u8 *inputP, volatile u8 *outputP,
                        u32 map)
{
    u32 difference = 0;
    /* Both generator coordinates exceed 2^256 - p, so each has a unique
     * 256-bit encoding modulo p. Match the input before field conversion. */
    for (u32 index = 0; index < 16U; index++)
        difference |= ReadBigEndian32(inputP + index * 4U) ^ kGeneratorWords[index];
    if (difference != 0U)
        return P256MultiplyGeneralPoint(scalarP, inputP, outputP, map);

    Order256 scalar;
    ReduceP256Scalar(&scalar, scalarP);
    u32 status = P256MultiplyGenerator(&scalar, outputP, map);
    ClearSecret(&scalar, sizeof(scalar));
    return status;
}

static u32 P256Map(const volatile u8 *inputP, volatile u8 *outputP)
{
    Point256 point;
    FeReadRawBigEndian(&point.x, inputP);
    FeReadRawBigEndian(&point.y, inputP + 32);
    FeReadRawBigEndian(&point.z, inputP + 64);
    return P256WritePoint(&point, outputP, 1U);
}

/* Convert a public scalar to signed non-adjacent form. Use width seven for
 * the precomputed generator and width five for a runtime point table. */
static void ScalarWnaf(s8 *digitsP, const volatile u8 *scalarP, u32 width)
{
    u32 words[9];
    u32 radix = 1U << width;
    u32 carry = 0, bit = 0;
    for (u32 index = 0; index < 8U; index++)
        words[index] = ReadBigEndian32(scalarP + (7U - index) * 4U);
    words[8] = 0;
    for (u32 index = 0; index < 257U; index++)
        digitsP[index] = 0;
    while (bit < 257U) {
        u32 word = bit >> 5;
        u32 shift = bit & 31U;
        u32 value = (words[word] >> shift) + carry;
        if (value & 1U) {
            /* The low odd digit clears this whole window. Carry out of a
             * negative digit into the next window. */
            if (shift + width > 32U)
                value += words[word + 1U] << (32U - shift);
            value &= radix - 1U;
            carry = value >> (width - 1U);
            digitsP[bit] = (s8)((int)value - (int)(carry * radix));
            bit += width;
        } else {
            /* An even bit plus carry is either zero or two. In both cases
             * the same carry applies at the next bit. */
            bit++;
        }
    }
}

typedef struct PublicPointEntry {
    Point256 point;
    Fe256 zSquared, zCubed;
} PublicPointEntry;

typedef struct PublicPointTable {
    PublicPointEntry jacobian[8];
    const Affine256 *affineP;
} PublicPointTable;

/* Co-Z addition with update (Goundar et al., IACR ePrint 2010/309).
 * Both public points share a nonzero Z. Update stepP to the sum's Z.
 * The result may alias oddP. For H=0, leave the inputs and output intact.
 * For an odd-multiple window we need the ratio Z_new/Z_old = H instead
 * of the full Z in each row. The step always has the full Z. */
static u32 PointAddSameZ(Point256 *resultP, Point256 *stepP,
                         const Point256 *oddP, u32 storeRatio)
{
    Fe256 h, r, hSquared, oddX, temporary;
    FeSubtract(&h, &oddP->x, &stepP->x);
    if (FeIsZero(&h))
        return 0;
    FeSubtract(&r, &oddP->y, &stepP->y);
    FeSquare(&hSquared, &h);
    FeMultiply(&stepP->x, &stepP->x, &hSquared);
    FeMultiply(&oddX, &oddP->x, &hSquared);
    /* The difference of the rescaled X coordinates is H^3. */
    FeSubtract(&temporary, &oddX, &stepP->x);
    FeMultiply(&stepP->y, &stepP->y, &temporary);
    FeSquare(&resultP->x, &r);
    FeSubtract(&resultP->x, &resultP->x, &stepP->x);
    FeSubtract(&resultP->x, &resultP->x, &oddX);
    FeSubtract(&temporary, &stepP->x, &resultP->x);
    FeMultiply(&resultP->y, &r, &temporary);
    FeSubtract(&resultP->y, &resultP->y, &stepP->y);
    FeMultiply(&stepP->z, &stepP->z, &h);
    resultP->z = storeRatio ? h : stepP->z;
    return 1;
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
/* Binary extended GCD for PUBLIC operands only. Each buffer contains
 * eight words of a GCD operand followed by eight of its coefficient.
 * Start with (a, scale) and (m, 0), with m prime and 0 < a < m.
 * Each pair (u, x) maintains u*scale = a*x mod m. The two operands
 * become odd, then each step replaces the larger by their difference
 * stripped of all factors of two. The operands remain coprime, so
 * they cannot be equal before one of them reaches 1. Only the
 * first operand changes, so we need to test only that one for 1.
 * Return the address of the corresponding coefficient. */
#define P256_GCD_CHAIN(base, first, next) \
    "ldmia " #base "!, {r3, r12}\n\t" \
    #first " r4, r4, r3\n\t" \
    #next " r5, r5, r12\n\t" \
    "ldmia " #base "!, {r3, r12}\n\t" \
    #next " r6, r6, r3\n\t" \
    #next " r7, r7, r12\n\t" \
    "ldmia " #base "!, {r3, r12}\n\t" \
    #next " r8, r8, r3\n\t" \
    #next " r9, r9, r12\n\t" \
    "ldmia " #base ", {r3, r12}\n\t" \
    #next " r10, r10, r3\n\t" \
    #next " r11, r11, r12\n\t" \
    "sub " #base ", " #base ", #24\n\t"

__attribute__((naked, noinline))
static const u32 *InvertPublic(u32 *first, u32 *second, const u32 *modulus)
{
    __asm__ volatile(
        "push {r4-r11, lr}\n\t"
        "ldmia r0, {r4-r11}\n\t"
        /* For even a, first remove its powers of two. Subtracting the
         * other coefficient below is harmless since it is still zero. */
        "tst r4, #1\n\t"
        "beq 3f\n\t"
        "1:\n\t"
        "cmp r4, #1\n\t"
        "bne 2f\n\t"
        "orr r3, r5, r6\n\t"
        "orr r3, r3, r7\n\t"
        "orr r3, r3, r8\n\t"
        "orr r3, r3, r9\n\t"
        "orr r3, r3, r10\n\t"
        "orrs r3, r3, r11\n\t"
        "beq 9f\n\t"

        "2:\n\t"
        P256_GCD_CHAIN(r1, subs, sbcs)
        "bcs 3f\n\t"
        /* Exchange the pairs and take the absolute difference. */
        "mov r3, r0\n\t"
        "mov r0, r1\n\t"
        "mov r1, r3\n\t"
        "rsbs r4, r4, #0\n\t"
        "rscs r5, r5, #0\n\t"
        "rscs r6, r6, #0\n\t"
        "rscs r7, r7, #0\n\t"
        "rscs r8, r8, #0\n\t"
        "rscs r9, r9, #0\n\t"
        "rscs r10, r10, #0\n\t"
        "rsc r11, r11, #0\n\t"
        /* Keep the difference in registers until it is odd. */
        "3: mov lr, #0\n\t"
        "4:\n\t"
        P256_ARM_SHIFT_RIGHT("lsr #1")
        "add lr, lr, #1\n\t"
        "tst r4, #1\n\t"
        "beq 4b\n\t"
        "stmia r0!, {r4-r11}\n\t"

        /* x = x-y mod m, then halve x once for each shift above. */
        "ldmia r0, {r4-r11}\n\t"
        "add r1, r1, #32\n\t"
        P256_GCD_CHAIN(r1, subs, sbcs)
        "sub r1, r1, #32\n\t"
        "bcs 5f\n\t"
        P256_GCD_CHAIN(r2, adds, adcs)
        "5: lsrs r3, r4, #1\n\t"
        "bcc 6f\n\t"
        /* For odd x, include bit 256 of x+m in the right shift. */
        P256_GCD_CHAIN(r2, adds, adcs)
        "6:\n\t"
        P256_ARM_SHIFT_RIGHT("rrx")
        "subs lr, lr, #1\n\t"
        "bne 5b\n\t"
        "stmia r0, {r4-r11}\n\t"
        "sub r0, r0, #32\n\t"
        "ldmia r0, {r4-r11}\n\t"
        "b 1b\n\t"

        "9: add r0, r0, #32\n\t"
        "pop {r4-r11, lr}\n\t"
        "bx lr\n\t"
    );
}
#undef P256_GCD_CHAIN
#undef P256_ARM_SHIFT_RIGHT

static __attribute__((noinline)) void InverseScaledPublic(
    u32 *result, const u32 *a, const u32 *modulus, const u32 *scale)
{
    u32 first[16], second[16];
    __builtin_memcpy(first, a, 32);
    __builtin_memcpy(first + 8, scale, 32);
    __builtin_memcpy(second, modulus, 32);
    __builtin_memset(second + 8, 0, 32);
    const u32 *inverse = InvertPublic(first, second, modulus);
    __builtin_memcpy(result, inverse, 32);
}
#endif

/* The peer Q is public. Keep 2Q at the same Z as the current odd
 * multiple. No odd multiple through 29Q equals +/-2Q for valid Q. */
static u32 BuildOddWindow(Point256 *tableP)
{
    Point256 twice;
    Fe256 squared, cubed, inverse;
    PointDouble(&twice, tableP);
    if (FeIsZero(&twice.z))
        return 0;
    /* Use the 3Q slot for Q rescaled to the initial Z of 2Q. */
    FeSquare(&squared, &twice.z);
    FeMultiply(&cubed, &squared, &twice.z);
    FeMultiply(&tableP[1].x, &tableP[0].x, &squared);
    FeMultiply(&tableP[1].y, &tableP[0].y, &cubed);
    const Point256 *oddP = &tableP[1];
    for (u32 i = 1; i < P256_WINDOW_ROWS; i++) {
        if (!PointAddSameZ(&tableP[i], &twice, oddP, 1))
            return 0;
        oddP = &tableP[i];
    }
    /* Normalize X and Y in reverse with one inversion. Multiplying
     * by each stored ratio recovers the previous inverse Z. Q was
     * already affine, so no prefix-product array is needed. */
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    /* Only the public peer determines this nonzero Z. For Z=zR the
     * coefficient R^2/Z = R/z keeps its inverse in Montgomery form. */
    InverseScaledPublic(inverse.v, twice.z.v, kP.v, kR2.v);
#else
    FeInverse(&inverse, &twice.z);
#endif
    for (u32 i = P256_WINDOW_ROWS - 1U; i > 0; i--) {
        FeSquare(&squared, &inverse);
        FeMultiply(&cubed, &squared, &inverse);
        FeMultiply(&tableP[i].x, &tableP[i].x, &squared);
        FeMultiply(&tableP[i].y, &tableP[i].y, &cubed);
        if (i > 1U)
            FeMultiply(&inverse, &inverse, &tableP[i].z);
    }
    return 1;
}

static void BuildPublicPointTable(PublicPointTable *tableP,
                                  const Fe256 *xP, const Fe256 *yP)
{
    if (FeEqual(xP, &kGeneratorOdd[0].x) &&
        FeEqual(yP, &kGeneratorOdd[0].y)) {
        tableP->affineP = kGeneratorOdd;
        return;
    }
    tableP->affineP = 0;
    PublicPointEntry *firstP = &tableP->jacobian[0];
    FeCopy(&firstP->point.x, xP);
    FeCopy(&firstP->point.y, yP);
    FeCopy(&firstP->point.z, &kR);
    FeCopy(&firstP->zSquared, &kR);
    FeCopy(&firstP->zCubed, &kR);
    Point256 twice;
    Fe256 twiceZ2, twiceZ3;
    PointDouble(&twice, &firstP->point);
    FeSquare(&twiceZ2, &twice.z);
    FeMultiply(&twiceZ3, &twice.z, &twiceZ2);
    u32 index = 1;
    if (!FeIsZero(&twice.z)) {
        /* The first output entry can hold the scaled Q until it is read. */
        Point256 *oddP = &tableP->jacobian[1].point;
        FeMultiply(&oddP->x, xP, &twiceZ2);
        FeMultiply(&oddP->y, yP, &twiceZ3);
        const Point256 *previousP = oddP;
        for (; index < 8U; index++) {
            Point256 *entryP = &tableP->jacobian[index].point;
            if (!PointAddSameZ(entryP, &twice, previousP, 0))
                break;
            previousP = entryP;
        }
        /* Restore the original 2Q before an exceptional fallback. */
        if (index > 1U && index < 8U)
            PointDouble(&twice, &firstP->point);
    }
    for (; index < 8U; index++) {
        PointAddPublic(&tableP->jacobian[index].point,
            &tableP->jacobian[index - 1U].point, &twice, &twiceZ2, &twiceZ3, 0);
    }
    for (index = 1; index < 8U; index++) {
        PublicPointEntry *entryP = &tableP->jacobian[index];
        FeSquare(&entryP->zSquared, &entryP->point.z);
        FeMultiply(&entryP->zCubed, &entryP->point.z, &entryP->zSquared);
    }
}

static u32 AddWnafDigit(Point256 *resultP, const Point256 *pointP,
                        const PublicPointTable *tableP, int digit,
                        Point256 *scaledP)
{
    u32 magnitude = digit < 0 ? (u32)(-digit) : (u32)digit;
    if (tableP->affineP != 0 || magnitude == 1U) {
        const Fe256 *xP, *yP;
        if (tableP->affineP != 0) {
            const Affine256 *pointP = &tableP->affineP[magnitude >> 1];
            xP = &pointP->x;
            yP = &pointP->y;
        } else {
            xP = &tableP->jacobian[0].point.x;
            yP = &tableP->jacobian[0].point.y;
        }
        Fe256 negated;
        if (digit < 0) {
            FeSubtract(&negated, &kZero, yP);
            yP = &negated;
        }
        return PointAddMixedPrepared(resultP, pointP, xP, yP, scaledP);
    } else {
        const PublicPointEntry *entryP = &tableP->jacobian[magnitude >> 1];
        return PointAddPrepared(resultP, pointP, &entryP->point,
            &entryP->zSquared, &entryP->zCubed, digit < 0, scaledP);
    }
}

/* Compute 2P+Q by adding Q to P, then using their shared Z to add P
 * again. Keep the original accumulator intact if an addition fails. */
static u32 PointDoubleAddDigit(Point256 *resultP, const PublicPointTable *tableP,
                               int digit)
{
    Point256 sum, scaled;
    return AddWnafDigit(&sum, resultP, tableP, digit, &scaled) &&
        PointAddSameZ(resultP, &scaled, &sum, 0);
}

/* ECDSA verification needs u1*G + u2*Q. Keeping both public scalar products,
 * their shared doubling schedule, the additions, and the final map inside one
 * native call avoids hundreds of 68K/ARM crossings. A generator operand uses
 * precomputed affine odd multiples and cheaper mixed-coordinate additions. */
static void P256Multiply2AddPoint(Point256 *resultP,
                                  const volatile u8 *scalarsP,
                                  const volatile u8 *pointsP)
{
    Fe256 leftX, leftY, rightX, rightY;
    PublicPointTable leftTable, rightTable;
    s8 leftDigits[257], rightDigits[257];
    int bit;
    FeReadBigEndian(&leftX, pointsP);
    FeReadBigEndian(&leftY, pointsP + 32);
    FeReadBigEndian(&rightX, pointsP + 64);
    FeReadBigEndian(&rightY, pointsP + 96);
    BuildPublicPointTable(&leftTable, &leftX, &leftY);
    BuildPublicPointTable(&rightTable, &rightX, &rightY);
    ScalarWnaf(leftDigits, scalarsP, leftTable.affineP ? 7U : 5U);
    ScalarWnaf(rightDigits, scalarsP + 32, rightTable.affineP ? 7U : 5U);
    PointSetInfinity(resultP);
    /* All inputs here are public. Leading zero columns leave infinity. */
    for (bit = 256; bit >= 0 && leftDigits[bit] == 0 && rightDigits[bit] == 0; bit--)
        ;
    if (bit < 0)
        return;
    int left = leftDigits[bit], right = rightDigits[bit];
    do {
        if (left) AddWnafDigit(resultP, resultP, &leftTable, left, 0);
        if (right) AddWnafDigit(resultP, resultP, &rightTable, right, 0);
        if (--bit < 0)
            break;
        left = leftDigits[bit];
        right = rightDigits[bit];
        if (left && PointDoubleAddDigit(resultP, &leftTable, left))
            left = 0;
        else if (!left && right && PointDoubleAddDigit(resultP, &rightTable, right))
            right = 0;
        else
            PointDouble(resultP, resultP);
    } while (1);
}

static u32 P256Multiply2Add(const volatile u8 *scalarsP,
                            const volatile u8 *pointsP, volatile u8 *outputP)
{
    Point256 result;
    P256Multiply2AddPoint(&result, scalarsP, pointsP);
    return P256WritePoint(&result, outputP, 1U);
}

/* P-256 order arithmetic is deliberately separate from field arithmetic:
 * n != p, so neither the field reduction constant nor FeInverse applies.
 * The binary inverse is variable-time and operates on public signatures.
 * The single-subtraction scalar reduction also accepts private input. */
static const Order256 kOrder = {{
    0xfc632551U, 0xf3b9cac2U, 0xa7179e84U, 0xbce6faadU,
    0xffffffffU, 0xffffffffU, 0x00000000U, 0xffffffffU
}};
static const Order256 kOrderR2 = {{
    0xbe79eea2U, 0x83244c95U, 0x49bd6fa6U, 0x4699799cU,
    0x2b6bec59U, 0x2845b239U, 0xf3d95620U, 0x66e12d94U
}};

static int OrderCompare(const Order256 *leftP, const Order256 *rightP)
{
    int index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 7; index >= 0; index--) {
        if (leftP->v[index] > rightP->v[index]) return 1;
        if (leftP->v[index] < rightP->v[index]) return -1;
    }
    return 0;
}

/* Only used with the public signature or its inverse calculation. */
static u32 OrderIsValue(const Order256 *valueP, u32 expected)
{
    u32 remaining = 0;
    if (valueP->v[0] != expected)
        return 0;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 i = 1; i < 8U; i++)
        remaining |= valueP->v[i];
    return remaining == 0;
}

static u32 OrderSubtract(Order256 *resultP, const Order256 *leftP,
                         const Order256 *rightP)
{
    u32 borrow = 0;
    u32 index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++) {
        resultP->v[index] = SubtractLimb(leftP->v[index], rightP->v[index], &borrow);
    }
    return borrow;
}

static __inline__ void OrderAddModulus(Order256 *valueP, u32 mask)
{
    u64 carry = 0;
    u32 index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 0; index < 8; index++) {
        u64 sum = (u64)valueP->v[index] +
            (kOrder.v[index] & mask) + carry;
        valueP->v[index] = (u32)sum;
        carry = sum >> 32;
    }
}

static void OrderSubtractMod(Order256 *resultP, const Order256 *leftP,
                             const Order256 *rightP)
{
    u32 borrow = OrderSubtract(resultP, leftP, rightP);
    OrderAddModulus(resultP, 0U - borrow);
}

#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
static void OrderInverse(Order256 *resultP, const Order256 *valueP)
{
    InverseScaledPublic(resultP->v, valueP->v, kOrder.v, kOne.v);
}
#else
/* The binary inverse uses public coefficients, so skip a zero correction. */
static void OrderSubtractModPublic(Order256 *resultP, const Order256 *leftP,
                                   const Order256 *rightP)
{
    if (OrderSubtract(resultP, leftP, rightP))
        OrderAddModulus(resultP, 0xffffffffU);
}

static void OrderShiftRight(Order256 *valueP)
{
    u32 top = 0;
    int index;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (index = 7; index >= 0; index--) {
        u32 next = valueP->v[index] & 1U;
        valueP->v[index] = (valueP->v[index] >> 1) | (top << 31);
        top = next;
    }
}

/* The order and inputs are public. For an odd coefficient, shift the
 * sum as it is assembled. Keep the carry above the top limb. */
static void OrderHalfMod(Order256 *valueP)
{
    if ((valueP->v[0] & 1U) == 0) {
        OrderShiftRight(valueP);
        return;
    }

    u64 sum = (u64)valueP->v[0] + kOrder.v[0];
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
    for (u32 index = 1; index < 8U; index++) {
        u32 low = (u32)sum;
        sum = (u64)valueP->v[index] + kOrder.v[index] + (sum >> 32);
        valueP->v[index - 1U] = (low >> 1) | ((u32)sum << 31);
    }
    valueP->v[7] = (u32)(sum >> 1);
}

static void OrderInverse(Order256 *resultP, const Order256 *valueP)
{
    Order256 u = *valueP;
    Order256 v = kOrder;
    Order256 x = {{1, 0, 0, 0, 0, 0, 0, 0}};
    Order256 y = {{0, 0, 0, 0, 0, 0, 0, 0}};
    /* The caller enforces 0 < value < prime n. Invariants: u=x*value mod n,
     * v=y*value mod n, 0<=x,y<n. The positive gcd operands strictly decrease. */
    while (!OrderIsValue(&u, 1) && !OrderIsValue(&v, 1)) {
        while ((u.v[0] & 1U) == 0) {
            OrderShiftRight(&u);
            OrderHalfMod(&x);
        }
        while ((v.v[0] & 1U) == 0) {
            OrderShiftRight(&v);
            OrderHalfMod(&y);
        }
        if (OrderCompare(&u, &v) >= 0) {
            OrderSubtract(&u, &u, &v);
            OrderSubtractModPublic(&x, &x, &y);
        } else {
            OrderSubtract(&v, &v, &u);
            OrderSubtractModPublic(&y, &y, &x);
        }
    }
    *resultP = OrderIsValue(&u, 1) ? x : y;
}
#endif

static void OrderMultiply(Order256 *resultP, const Order256 *leftP,
                          const Order256 *rightP)
{
    u32 t[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    u32 outer;
    for (outer = 0; outer < 8; outer++) {
        u64 carry = 0, top;
        u32 inner, multiplier;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (inner = 0; inner < 8; inner++) {
            u64 value = (u64)leftP->v[inner] * rightP->v[outer] + t[inner] + carry;
            t[inner] = (u32)value;
            carry = value >> 32;
        }
        top = (u64)t[8] + carry;
        t[8] = (u32)top;
        multiplier = t[0] * 0xee00bc4fU; /* -n^-1 modulo 2^32 */
        carry = 0;
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
        for (inner = 0; inner < 8; inner++) {
            u64 value = (u64)multiplier * kOrder.v[inner] + t[inner] + carry;
            if (inner != 0) t[inner - 1] = (u32)value;
            carry = value >> 32;
        }
        {
            u64 value = (u64)t[8] + carry;
            t[7] = (u32)value;
            t[8] = (u32)((top >> 32) + (value >> 32));
        }
    }
    {
        Order256 value, reduced;
        u32 index, borrow, mask;
        for (index = 0; index < 8; index++) value.v[index] = t[index];
        borrow = OrderSubtract(&reduced, &value, &kOrder);
        mask = 0U - ((t[8] != 0U) | (borrow ^ 1U));
        for (index = 0; index < 8; index++)
            resultP->v[index] = (value.v[index] & ~mask) | (reduced.v[index] & mask);
    }
}

static void OrderRead(Order256 *valueP, const volatile u8 *bytesP)
{
    u32 index;
    for (index = 0; index < 8; index++)
        valueP->v[index] = ReadBigEndian32(bytesP + (7U - index) * 4U);
}

/* Since n > 2^255, subtract n once and add it back on underflow. */
static void ReduceP256Scalar(Order256 *resultP, const volatile u8 *scalarP)
{
    OrderRead(resultP, scalarP);
    OrderSubtractMod(resultP, resultP, &kOrder);
}

/* Choose K = k for odd k and K = n-k for even k, including zero.
 * Return the mask for negating the final point when K = n-k. */
static u32 MakeOddScalar(Order256 *resultP, const Order256 *scalarP)
{
    Order256 negative;
    u32 mask = (scalarP->v[0] & 1U) - 1U;
    OrderSubtract(&negative, &kOrder, scalarP);
    for (u32 i = 0; i < 8U; i++)
        resultP->v[i] = scalarP->v[i] ^ ((negative.v[i] ^ scalarP->v[i]) & mask);
    ClearSecret(&negative, sizeof(negative));
    return mask;
}

static void OrderWrite(volatile u8 *bytesP, const Order256 *valueP)
{
    u32 index;
    for (index = 0; index < 8; index++)
        WriteBigEndian32(bytesP + (7U - index) * 4U, valueP->v[index]);
}

/* Match wc_ecc_gen_k's 320-bit draw modulo n. Once the leading 256
 * bits are reduced, each appended bit gives a value below 2*n. Restore
 * n only when subtraction borrowed and the shift had no high carry. */
static u32 P256KeyGen(const volatile u8 *randomP, volatile u8 *outputP)
{
    Order256 k;
    ReduceP256Scalar(&k, randomP);
    for (u32 i = 32; i < 40; i++) {
        u32 octet = randomP[i];
        for (u32 bit = 8; bit != 0; bit--) {
            u32 carry = (octet >> (bit - 1)) & 1U;
            for (u32 j = 0; j < 8; j++) {
                u32 word = k.v[j];
                k.v[j] = (word << 1) | carry;
                carry = word >> 31;
            }
            u32 borrow = OrderSubtract(&k, &k, &kOrder);
            OrderAddModulus(&k, 0U - (borrow & (carry ^ 1U)));
        }
    }
    /* A zero scalar gives infinity, rejected before writing the point. */
    u32 status = P256MultiplyGenerator(&k, outputP + 32, 1);
    if (status == PALM_TLS_ARMLET_SUCCESS) OrderWrite(outputP, &k);
    ClearSecret(&k, sizeof(k));
    return status;
}

static u32 P256OrderScalars(const volatile u8 *inputP, volatile u8 *outputP)
{
    Order256 e, r, s, inverse, montgomeryInverse, u1, u2;
    OrderRead(&e, inputP);
    OrderRead(&r, inputP + 32);
    OrderRead(&s, inputP + 64);
    if (OrderIsValue(&r, 0) || OrderIsValue(&s, 0) ||
        OrderCompare(&r, &kOrder) >= 0 || OrderCompare(&s, &kOrder) >= 0)
        return PALM_TLS_ARMLET_ERROR;
    /* Any 256-bit digest is below 2*n, hence one subtraction suffices. */
    if (OrderCompare(&e, &kOrder) >= 0) OrderSubtract(&e, &e, &kOrder);
    OrderInverse(&inverse, &s);
    OrderMultiply(&montgomeryInverse, &inverse, &kOrderR2);
    /* One Montgomery operand produces normal-domain scalar products. */
    OrderMultiply(&u1, &e, &montgomeryInverse);
    OrderMultiply(&u2, &r, &montgomeryInverse);
    OrderWrite(outputP, &u1);
    OrderWrite(outputP + 32, &u2);
    OrderWrite(outputP + 64, &inverse);
    return PALM_TLS_ARMLET_SUCCESS;
}

static u32 FeIsCanonical(const Fe256 *valueP)
{
    u64 borrow = 0;
    u32 index;
    for (index = 0; index < 8U; index++) {
        u64 right = (u64)kP.v[index] + borrow;
        borrow = (u64)valueP->v[index] < right;
    }
    return (u32)borrow;
}

static u32 P256Verify(const volatile u8 *scalarsP, const volatile u8 *pointsP,
                      volatile u8 *outputP)
{
    Point256 result;
    Order256 r;
    Fe256 zSquared, candidate, expected;
    OrderRead(&r, scalarsP + 64);
    if (OrderIsValue(&r, 0) || OrderCompare(&r, &kOrder) >= 0)
        return PALM_TLS_ARMLET_ERROR;
    P256Multiply2AddPoint(&result, scalarsP, pointsP);
    if (FeIsZero(&result.z)) return PALM_TLS_ARMLET_ERROR;

    /* Affine x is X/Z^2. Because p < 2*n, only r and r+n can match x
     * modulo n. Check r+n only if it is below p, before field reduction. */
    FeSquare(&zSquared, &result.z);
    for (u32 index = 0; index < 8U; index++) candidate.v[index] = r.v[index];
    FeMultiply(&expected, &candidate, &kR2);
    FeMultiply(&expected, &expected, &zSquared);
    u32 match = FeEqual(&result.x, &expected);
    if (!match) {
        u64 carry = 0;
        for (u32 index = 0; index < 8U; index++) {
            u64 sum = (u64)r.v[index] + kOrder.v[index] + carry;
            candidate.v[index] = (u32)sum;
            carry = sum >> 32;
        }
        if (!carry && FeIsCanonical(&candidate)) {
            FeMultiply(&expected, &candidate, &kR2);
            FeMultiply(&expected, &expected, &zSquared);
            match = FeEqual(&result.x, &expected);
        }
    }
    outputP[0] = (u8)match;
    return PALM_TLS_ARMLET_SUCCESS;
}

/* Public-key validation must reject noncanonical coordinates BEFORE converting
 * into Montgomery form: reducing x or y would accept forbidden encodings. */
static u32 P256Validate(const volatile u8 *pointP, u32 reserved1, u32 reserved2)
{
    static const Fe256 bMontgomery = {{
        0x29c4bddfU, 0xd89cdf62U, 0x78843090U, 0xacf005cdU, 0xf7212ed6U, 0xe5a220abU, 0x04874834U, 0xdc30061dU
    }};
    Fe256 x, y, squared, equation, temporary;
    if (reserved1 || reserved2) return PALM_TLS_ARMLET_ERROR;
    FeReadRawBigEndian(&x, pointP);
    FeReadRawBigEndian(&y, pointP + 32);
    if (!FeIsCanonical(&x) || !FeIsCanonical(&y))
        return PALM_TLS_ARMLET_P256_OUT_OF_RANGE;
    FeMultiply(&x, &x, &kR2);
    FeMultiply(&y, &y, &kR2);
    FeSquare(&squared, &y);
    FeSquare(&temporary, &x);
    FeMultiply(&equation, &temporary, &x);
    FeDouble(&temporary, &x);
    FeAdd(&temporary, &temporary, &x);
    FeSubtract(&equation, &equation, &temporary);
    FeAdd(&equation, &equation, &bMontgomery);
    return FeEqual(&squared, &equation) ? PALM_TLS_ARMLET_P256_SUCCESS :
        PALM_TLS_ARMLET_P256_INVALID_POINT;
}

/* Batched raw-field diagnostics use the production primitives, including
 * in-place aliases. The public iteration count amortizes PceNativeCall and
 * byte marshaling; every result feeds the next operation. */
static u32 P256Field(const volatile u8 *leftP, const volatile u8 *rightP,
                     volatile u8 *outputP, u32 operation, u32 count)
{
    Fe256 a, b;
    u32 index;
    if (count == 0U || operation > PALM_TLS_ARMLET_FIELD_REDUCE)
        return PALM_TLS_ARMLET_ERROR;
    FeReadRawBigEndian(&a, leftP);
    FeReadRawBigEndian(&b, rightP);
    if ((operation != PALM_TLS_ARMLET_FIELD_REDUCE && !FeIsCanonical(&a)) ||
        (operation != PALM_TLS_ARMLET_FIELD_SQUARE && !FeIsCanonical(&b)))
        return PALM_TLS_ARMLET_ERROR;
    for (index = 0; index < count; index++) {
        if (operation == PALM_TLS_ARMLET_FIELD_MULTIPLY)
            FeMultiply(&a, &a, &b);
        else if (operation == PALM_TLS_ARMLET_FIELD_SQUARE)
            FeSquare(&a, &a);
        else {
            u32 wide[16];
            u32 limb;
            for (limb = 0; limb < 8U; limb++) {
                wide[limb] = a.v[limb];
                wide[limb + 8U] = b.v[limb];
            }
            FeReduceWide(&a, wide);
        }
    }
    FeWriteRawBigEndian(outputP, &a);
    return PALM_TLS_ARMLET_SUCCESS;
}

#include "ed25519_field.inc"

/* Every Base64 digit and LF sets a bit in 0x52. Also test bit 0
 * XOR bit 5 to admit CR. NUL and '-' clear all four tested bits.
 * Subtraction sets the high bit of any clear byte. Other characters
 * can also match, so confirm the whole group in input order. */
static u32 PemPossibleMarker(u32 word)
{
    word ^= (word & 0x20202020U) >> 5;
    return (word & 0x53535353U) - 0x01010101U;
}

/* Leave the marker and embedded NUL handling to wolfSSL. */
static u32 PemPrefix(const u8 *input, u32 length)
{
    u32 i = 0;
    while (i < length && !ARMLET_ALIGNED(input + i)) {
        if (input[i] == 0 || input[i] == '-') return i;
        i++;
    }
    while (length - i >= 16U) {
        const AliasU32 *p = (const AliasU32 *)(input + i);
        if ((PemPossibleMarker(p[0]) |
             PemPossibleMarker(p[1]) |
             PemPossibleMarker(p[2]) |
             PemPossibleMarker(p[3])) & 0x80808080U) {
            for (u32 j = 0; j < 16; j++) {
                if (input[i + j] == 0 || input[i + j] == '-') return i + j;
            }
        }
        i += 16;
    }
    while (i < length && input[i] != 0 && input[i] != '-') i++;
    return i;
}

/* Public certificate input only. A signed byte load sign-extends each
 * invalid digit, including padding, to UINT_MAX on conversion to u32. */
static u32 Base64Digit(u8 c)
{
    static const s8 value[256] = {
        [0 ... '+' - 1] = -1, ['+'] = 62, ['+' + 1 ... '/' - 1] = -1, ['/'] = 63,
        ['0'] = 52,53,54,55,56,57,58,59,60,61, ['9' + 1 ... 'A' - 1] = -1,
        ['A'] = 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,
        ['Z' + 1 ... 'a' - 1] = -1,
        ['a'] = 26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,
        ['z' + 1 ... 255] = -1
    };
#if defined(__clang__) && defined(__arm__) && !defined(__thumb__)
    /* Keep the byte index in the load. Clang otherwise emits an ADD
     * to form the address before each signed load on ARMv4T. */
    u32 digit;
    __asm__("ldrsb %0, [%1, %2]" : "=r" (digit)
            : "r" (value), "r" ((u32)c), "m" (value));
    return digit;
#else
    return (u32)value[c];
#endif
}

/* Every invalid digit maps to UINT_MAX. Even after the largest
 * shift its high byte survives the OR. Valid quartets fit in 24 bits. */
static __inline__ u32 Base64Quartet(const u8 *p)
{
    return (Base64Digit(p[0]) << 18) | (Base64Digit(p[1]) << 12) |
           (Base64Digit(p[2]) << 6) | Base64Digit(p[3]);
}

static __inline__ void Base64Write(u8 *out, u32 value)
{
    out[0] = (u8)(value >> 16);
    out[1] = (u8)(value >> 8);
    out[2] = (u8)value;
}

/* Stop before padding or an irregular line break. wolfSSL resumes at that
 * exact quartet and retains its normal padding, whitespace and error rules. */
#ifndef PALM_ARMLET_HOST_TEST
static
#endif
u32 PalmTlsBase64Prefix(const u8 *input, u32 length, u8 *out, u32 capacity,
                        u32 *written)
{
    u32 used = 0, size = 0;
    while (length - used >= 4 && capacity - size >= 3) {
        u32 start = used;
        if (input[start] == '\n') start++;
        else if (input[start] == '\r' && input[start + 1] == '\n') start += 2;
        if (length - start < 4) break;
        u32 v0 = Base64Quartet(input + start);
        /* Four quartets fit evenly into a 64-character PEM line. If
         * any later quartet is irregular, commit just the first one. */
        if (length - start >= 16 && capacity - size >= 12) {
            u32 v1 = Base64Quartet(input + start + 4);
            u32 v2 = Base64Quartet(input + start + 8);
            u32 v3 = Base64Quartet(input + start + 12);
            if (((v0 | v1 | v2 | v3) >> 24) == 0) {
                Base64Write(out + size, v0);
                Base64Write(out + size + 3, v1);
                Base64Write(out + size + 6, v2);
                Base64Write(out + size + 9, v3);
                size += 12;
                used = start + 16;
                continue;
            }
        }
        if (v0 >> 24) break;
        Base64Write(out + size, v0);
        size += 3;
        used = start + 4;
    }
    *written = size;
    return used;
}

/* Each V2 relocation group names one target bank. Load just the low
 * halfword of each linked address. The Palm buffers need only two-byte
 * alignment, so use the byte helpers even for a four-byte result. */
static u32 RelocateBank(const volatile u8 *requestP)
{
    u32 scratch = ReadBigEndian32(requestP + 4);
    u32 size = ReadBigEndian32(requestP + 8);
    u32 offsets = ReadBigEndian32(requestP + 12);
    u32 remaining = ReadBigEndian32(requestP + 16);
    u32 target = ReadBigEndian32(requestP + 20);
    u32 mode = requestP[1];
    if ((mode && mode != PALM_TLS_ARMLET_RELOC_BANK) || requestP[2] || !target ||
        size < 4 || size > 65536U || !remaining || remaining > 65535U ||
        !AddressRangeValid(scratch, size) || !AddressRangeValid(offsets, 2U * remaining) ||
        (mode && !AddressRangeValid(target, 4U * PALM_TLS_ARMLET_RELOC_BANKS)))
        return PALM_TLS_ARMLET_ERROR;
    u8 *bankP = ARMLET_POINTER(scratch);
    const u8 *listP = ARMLET_POINTER(offsets);
    while (remaining) {
        /* Mode zero is the original single-group request. For a whole
         * source bank validate each target before reading its offsets. */
        u32 base = target, count = remaining;
        if (mode) {
            if (remaining < 2) return PALM_TLS_ARMLET_ERROR;
            u32 index = ReadDigit(listP, 0);
            count = ReadDigit(listP, 1);
            listP += 4;
            remaining -= 2;
            if (index >= PALM_TLS_ARMLET_RELOC_BANKS || !count || count > remaining)
                return PALM_TLS_ARMLET_ERROR;
            base = ReadBigEndian32(ARMLET_POINTER(target) + 4U * index);
            if (!base) return PALM_TLS_ARMLET_ERROR;
        }
        remaining -= count;
        for (u32 i = 0; i < count; i++) {
            u32 pos = 2U * ReadDigit(listP, i);
            if (pos > size - 4U)
                return PALM_TLS_ARMLET_ERROR;
            WriteBigEndian32(bankP + pos, base + ReadDigit(bankP + pos, 1));
        }
        listP += 2U * count;
    }
    return PALM_TLS_ARMLET_SUCCESS;
}

/* Read one bounded DER header. Return the end of the item and set the
 * content offset, or return zero for wolfSSL to handle the original input.
 * Only definite, minimal lengths representable by Palm's signed int fit. */
static u32 DerHeader(const u8 *input, u32 pos, u32 limit, u32 tag, u32 *content)
{
    if (pos >= limit || limit - pos < 2 || input[pos] != tag) return 0;
    u32 len = input[pos + 1];
    pos += 2;
    if (len == 0x81 && pos < limit) {
        len = input[pos++];
        if (len < 128) return 0;
    } else if (len == 0x82 && limit - pos >= 2) {
        len = ((u32)input[pos] << 8) | input[pos + 1];
        pos += 2;
        if (len < 256 || len > 32767) return 0;
    } else if (len >= 128) return 0;
    if (len > limit - pos) return 0;
    *content = pos;
    return pos + len;
}

/* Decode the whole [3] EXPLICIT Extensions list before any extension
 * values are processed. Keep OID bytes intact for wolfSSL's exact lookup. */
static u32 CertExtensions(const volatile u8 *args, volatile u8 *out)
{
    u32 base = ReadBigEndian32(args);
    u32 size = ReadBigEndian32(args + 4);
    if (!size || size > 32767 || !AddressRangeValid(base, size))
        return PALM_TLS_ARMLET_ERROR;
    const u8 *input = ARMLET_POINTER(base);
    u32 pos, count = 0;
    if (DerHeader(input, 0, size, 0xa3, &pos) != size ||
        DerHeader(input, pos, size, 0x30, &pos) != size || pos == size)
        return PALM_TLS_ARMLET_ERROR;
    while (pos < size) {
        if (count == PALM_TLS_ARMLET_MAX_EXTENSIONS)
            return PALM_TLS_ARMLET_ERROR;
        u32 end = DerHeader(input, pos, size, 0x30, &pos);
        if (!end) return PALM_TLS_ARMLET_ERROR;
        u32 oid, next = DerHeader(input, pos, end, 0x06, &oid);
        if (!next || next - oid < 3 || next - oid > 255 || (input[next - 1] & 0x80))
            return PALM_TLS_ARMLET_ERROR;

        /* critical BOOLEAN DEFAULT FALSE. Keep the raw byte as wolfSSL's
         * GetASN_Int8Bit does, including noncanonical true values. */
        pos = next;
        u8 critical = 0;
        if (pos < end && input[pos] == 0x01) {
            if (end - pos < 3 || input[pos + 1] != 1) return PALM_TLS_ARMLET_ERROR;
            critical = input[pos + 2];
            pos += 3;
        }
        if (DerHeader(input, pos, end, 0x04, &pos) != end)
            return PALM_TLS_ARMLET_ERROR;
        volatile u8 *entry = out + 4 + count * PALM_TLS_ARMLET_EXTENSION_BYTES;
        WriteDigit(entry, 0, oid);
        entry[2] = (u8)(next - oid);
        entry[3] = critical;
        WriteDigit(entry, 2, pos);
        WriteDigit(entry, 3, end - pos);
        count++;
        pos = end;
    }
    WriteBigEndian32(out, count);
    return PALM_TLS_ARMLET_SUCCESS;
}

/* Scan a complete Name before handing any attributes to GetRDN. Accept
 * one AttributeTypeAndValue per SET and leave uncommon encodings to the
 * original template decoder. Keep the hash workspace out of dispatch. */
static __attribute__((noinline))
u32 CertName(const volatile u8 *args, volatile u8 *out)
{
    u32 base = ReadBigEndian32(args);
    u32 size = ReadBigEndian32(args + 4);
    if (size < 2 || size > 32767 || !AddressRangeValid(base, size))
        return PALM_TLS_ARMLET_ERROR;
    const u8 *input = ARMLET_POINTER(base);
    u32 pos, count = 0;
    if (DerHeader(input, 0, size, 0x30, &pos) != size)
        return PALM_TLS_ARMLET_ERROR;
    WriteDigit(out + 32, 0, pos);
    while (pos < size) {
        if (count == PALM_TLS_ARMLET_MAX_RDNS)
            return PALM_TLS_ARMLET_ERROR;
        u32 end = DerHeader(input, pos, size, 0x31, &pos);
        if (!end || DerHeader(input, pos, end, 0x30, &pos) != end)
            return PALM_TLS_ARMLET_ERROR;
        u32 oid, next = DerHeader(input, pos, end, 0x06, &oid);
        if (!next || next == end || next - oid < 3 || next - oid > 255 ||
            (input[next - 1] & 0x80))
            return PALM_TLS_ARMLET_ERROR;

        /* Match rdnChoice. Let wolfSSL validate multibyte UTF-8 and
         * retain GetRDN's OID-specific BIT STRING handling. */
        u8 tag = input[next];
        if (tag != 0x13 && tag != 0x16 && tag != 0x0c && tag != 0x14 &&
            tag != 0x1c && tag != 0x1e && tag != 0x03)
            return PALM_TLS_ARMLET_ERROR;
        if (DerHeader(input, next, end, tag, &pos) != end)
            return PALM_TLS_ARMLET_ERROR;
        if (tag == 0x0c) {
            for (u32 i = pos; i < end; i++)
                if (input[i] & 0x80) return PALM_TLS_ARMLET_ERROR;
        }
        volatile u8 *entry = out + PALM_TLS_ARMLET_NAME_HEADER_BYTES +
                             count * PALM_TLS_ARMLET_RDN_BYTES;
        WriteDigit(entry, 0, oid);
        entry[2] = (u8)(next - oid);
        entry[3] = tag;
        WriteDigit(entry, 2, pos);
        WriteDigit(entry, 3, end - pos);
        count++;
        pos = end;
    }
    WriteDigit(out + 32, 1, count);

    /* Hash the original Name including its tag and length. Only the
     * partial block and SHA-256 padding need a local copy. */
    u32 state[8], words[32];
    u32 remain = size & 63U, padded = remain <= 55U ? 64U : 128U;
    u8 *tail = (u8 *)words;
    Sha256Init(state);
    if (size >= 64U) Sha256Blocks(state, input, size / 64U);
    for (u32 i = remain / 4U; i < padded / 4U - 1U; i++)
        words[i] = 0;
    for (u32 i = 0; i < remain; i++)
        tail[i] = input[size - remain + i];
    tail[remain] = 0x80;
    WriteBigEndian32(tail + padded - 4U, size * 8U);
    Sha256Blocks(state, tail, padded / 64U);
    Sha256WriteState(out, state);
    return PALM_TLS_ARMLET_SUCCESS;
}

/* Walk wolfSSL's fixed outer X.509 template in one call. Each Palm ASNItem
 * is depth, tag, flags (constructed/header-only) and optional/choice number.
 * No external state is changed: unsupported shapes return to GetASN_Items
 * with its destination and cursor still untouched. */
static u32 CertItems(const volatile u8 *args, volatile u8 *out)
{
    u32 base = ReadBigEndian32(args);
    u32 size = ReadBigEndian32(args + 4);
    u32 pos = ReadBigEndian32(args + 8);
    u32 table = ReadBigEndian32(args + 12);
    if (pos >= size || !AddressRangeValid(base, size) ||
        !AddressRangeValid(table, 4 * PALM_TLS_ARMLET_CERT_ITEMS))
        return PALM_TLS_ARMLET_ERROR;

    const u8 *input = ARMLET_POINTER(base);
    const u8 *items = ARMLET_POINTER(table);
    u32 end[5], depth = 0, choices = 0;
    end[0] = size;
    for (u32 i = 0; i < PALM_TLS_ARMLET_CERT_ITEMS; i++) {
        const u8 *item = items + 4 * i;
        u32 level = item[0], flags = item[2], optional = item[3];
        while (depth > level) {
            if (pos != end[depth]) return PALM_TLS_ARMLET_ERROR;
            depth--;
        }
        if (depth != level || optional > 3) return PALM_TLS_ARMLET_ERROR;
        u32 limit = end[depth];
        if (pos == limit || (input[pos] & ~0x20U) != item[1]) {
            if (!optional) return PALM_TLS_ARMLET_ERROR;
            /* Missing optional containers and their children all point to
             * the next item. The key decoder uses this to find the SPKI end. */
            do {
                WriteBigEndian32(out, pos);
                WriteBigEndian32(out + 4, 0);
                WriteBigEndian32(out + 8, 0);
                out += 12;
                if (i + 1 == PALM_TLS_ARMLET_CERT_ITEMS ||
                    items[4 * (i + 1)] <= level) break;
                i++;
            } while (1);
            continue;
        }
        u32 offset = pos;
        u32 tag = item[1] | ((flags & 0x80U) >> 2);
        u32 next = DerHeader(input, pos, limit, tag, &pos);
        if (!next) return PALM_TLS_ARMLET_ERROR;
        WriteBigEndian32(out, offset);
        WriteBigEndian32(out + 4, pos);
        WriteBigEndian32(out + 8, next - pos);
        out += 12;
        if (flags & 0x40U) {
            if (depth == 4) return PALM_TLS_ARMLET_ERROR;
            end[++depth] = next;
            continue;
        }
        pos = next;
        if (optional > 1) {
            /* The template uses numbered choices 2 and 3. Unlike absent
             * items, alternatives skipped after a match stay zeroed. */
            choices |= 1U << optional;
            while (i + 1 < PALM_TLS_ARMLET_CERT_ITEMS &&
                   items[4 * (i + 1) + 3] == optional) {
                WriteBigEndian32(out, 0);
                WriteBigEndian32(out + 4, 0);
                WriteBigEndian32(out + 8, 0);
                out += 12;
                i++;
            }
        }
    }
    while (depth) {
        if (pos != end[depth--]) return PALM_TLS_ARMLET_ERROR;
    }
    return choices == ((1U << 2) | (1U << 3)) ?
        PALM_TLS_ARMLET_SUCCESS : PALM_TLS_ARMLET_ERROR;
}

/* Compare calendar fields in wolfSSL's order without converting a
 * certificate year to a Palm or Unix epoch. A zero day key is invalid. */
typedef struct TrustTime {
    u32 day;
    u32 time;
} TrustTime;

static u32 TrustClock(const volatile u8 *tm, TrustTime *now)
{
    u32 sec = ReadDigit(tm, 0), min = ReadDigit(tm, 1), hour = ReadDigit(tm, 2);
    u32 day = ReadDigit(tm, 3), month = ReadDigit(tm, 4), year = ReadDigit(tm, 5);
    if (sec > 61 || min > 59 || hour > 23 || !day || day > 31 ||
        month > 11 || year < 70 || year > 199 ||
        ReadDigit(tm, 6) > 6 || ReadDigit(tm, 7) > 365)
        return 0;
    now->day = ((year + 1900) << 16) | ((month + 1) << 8) | day;
    now->time = (hour << 16) | (min << 8) | sec;
    return 1;
}

/* The public date digits map to 128..137, all other bytes to zero.
 * A pair of digits gives 1408..1507. Even the largest malformed
 * pair (137, 0) is below 1408, so unsigned subtraction sends it
 * outside every valid field range. The caller checks each bound. */
static __inline__ __attribute__((always_inline)) u32 TrustPair(const u8 *digits)
{
    static const u8 value[256] = {
        ['0'] = 128, 129, 130, 131, 132, 133, 134, 135, 136, 137
    };
    return 10U * value[digits[0]] + value[digits[1]] - 11U * 128U;
}

/* Only handle exact, seconds-precision Zulu encodings. A false result,
 * including an expired or future anchor, requests the original checks. */
static u32 TrustDate(const u8 *der, u32 size, const TrustTime *now, u32 before)
{
    if (!((size == 15 && der[0] == 0x17) || (size == 17 && der[0] == 0x18)) ||
        der[1] != size - 2 || der[size - 1] != 'Z')
        return 0;
    /* Both encodings end in YYMMDDhhmmssZ. Decode in place and
     * validate every field even when the year decides the comparison. */
    const u8 *digits = der + (size - 13);
    u32 year = TrustPair(digits);
    if (year > 99) return 0;
    if (size == 15) {
        year += year >= 50 ? 1900 : 2000;
    } else {
        u32 century = TrustPair(der + 2);
        if (century > 99) return 0;
        year += century * 100;
    }
    u32 month = TrustPair(digits + 2), date = TrustPair(digits + 4);
    if (!month || month > 12 || !date || date > 31) return 0;
    u32 day = (year << 16) | (month << 8) | date;
    u32 hour = TrustPair(digits + 6), minute = TrustPair(digits + 8);
    u32 second = TrustPair(digits + 10);
    if (hour > 23 || minute > 59 || second > 59) return 0;
    u32 time = (hour << 16) | (minute << 8) | second;
    if (day != now->day) return before ? day < now->day : day > now->day;
    return before ? time <= now->time : time >= now->time;
}

/* The validated template's validity SEQUENCE (row 10) contains just the
 * two time choices. Reuse its bounds and the existing certificate call. */
static u32 TrustItems(const volatile u8 *args, volatile u8 *out)
{
    if (CertItems(args, out) != PALM_TLS_ARMLET_SUCCESS)
        return PALM_TLS_ARMLET_ERROR;
    const volatile u8 *validity = out + 10 * 12;
    u32 pos = ReadBigEndian32(validity + 4);
    u32 size = ReadBigEndian32(validity + 8);
    TrustTime now;
    u32 valid = 0;
    if (pos && size >= 30 && size <= 34 && TrustClock(args + 16, &now)) {
        const u8 *pair = ARMLET_POINTER(ReadBigEndian32(args)) + pos;
        u32 n = pair[1] + 2U;
        valid = n < size && TrustDate(pair, n, &now, 1) &&
                TrustDate(pair + n, size - n, &now, 0);
    }
    WriteBigEndian32(out + PALM_TLS_ARMLET_TRUST_DATE_OFFSET, valid);
    return PALM_TLS_ARMLET_SUCCESS;
}

/* Read only the cache's privately owned list, never links from the DER.
 * A node holds next, two 36-byte DER slots and two 16-bit lengths. */
static u32 AnchorDates(const volatile u8 *args)
{
    u32 address = ReadBigEndian32(args);
    TrustTime now;
    if (!TrustClock(args + 4, &now)) return PALM_TLS_ARMLET_ERROR;
    for (u32 i = 0; i < PALM_TLS_ARMLET_MAX_ANCHOR_DATES; i++) {
        if (!AddressRangeValid(address, PALM_TLS_ARMLET_ANCHOR_DATE_BYTES))
            return PALM_TLS_ARMLET_ERROR;
        const u8 *node = ARMLET_POINTER(address);
        if (!TrustDate(node + 4, ReadDigit(node + 76, 0), &now, 1) ||
            !TrustDate(node + 40, ReadDigit(node + 76, 1), &now, 0))
            return PALM_TLS_ARMLET_ERROR;
        address = ReadBigEndian32(node);
        if (!address) return PALM_TLS_ARMLET_SUCCESS;
    }
    return PALM_TLS_ARMLET_ERROR;
}

/* Read the caller's big-endian chaining state and whole blocks directly.
 * Both transforms validate the count and consume all input before writing
 * the new state, including when the two ranges overlap. */
static u32 ShaBlocks(const volatile u8 *requestP)
{
    u32 size = requestP[1], count = requestP[2];
    u32 state = ReadBigEndian32(requestP + 4);
    u32 input = ReadBigEndian32(requestP + 8);
    if ((size != 32U && size != 64U) || !AddressRangeValid(state, size) ||
        !AddressRangeValid(input, 2U * size * count) || !count)
        return PALM_TLS_ARMLET_ERROR;
    u8 *digest = ARMLET_POINTER(state);
    const u8 *blocks = ARMLET_POINTER(input);
    return size == 32U ? Sha256Transform(digest, blocks, digest, count) :
                         Sha512Transform(digest, blocks, digest, count);
}

ARMLET_ENTRY_ATTRIBUTES
u32 PalmTlsArmletEntry(const void *emulStateP, void *userDataP,
                       void *call68KFuncP)
{
    volatile u8 *requestP = (volatile u8 *)userDataP;
    volatile u8 *leftP;
    volatile u8 *rightP;
    volatile u8 *outputP;
    u32 leftUsed;
    u32 rightUsed;
    (void)emulStateP;
    (void)call68KFuncP;
    if (requestP == (void *)0 || requestP[0] != PALM_TLS_ARMLET_VERSION)
        return PALM_TLS_ARMLET_ERROR;
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_RELOCATE)
        return RelocateBank(requestP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_SHA_BLOCKS)
        return ShaBlocks(requestP);
    leftP = requestP + PALM_TLS_ARMLET_LEFT_OFFSET;
    rightP = requestP + PALM_TLS_ARMLET_RIGHT_OFFSET;
    outputP = requestP + PALM_TLS_ARMLET_OUTPUT_OFFSET;
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_SHA256_TRANSFORM)
        return Sha256Transform(leftP, rightP, outputP, requestP[2]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_HMAC_SHA256)
        return HmacSha256(leftP, requestP[1], rightP, requestP[2], outputP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_SHA512_TRANSFORM)
        return Sha512Transform(leftP, rightP, outputP, requestP[2]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_HMAC_SHA384)
        return HmacSha384(leftP, requestP[1], rightP, requestP[2], outputP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_AES_GCM)
        return AesGcm(leftP, rightP, outputP, requestP[1]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_AES_GCM_PREPARE)
        return AesGcmPrepare(requestP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_AES_GCM_RECORD ||
        requestP[3] == PALM_TLS_ARMLET_COMMAND_AES_GCM_CACHED_RECORD)
        return AesGcmRecord(requestP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_CHACHA_POLY)
        return ChaChaPoly(leftP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_MUL)
        return P256Multiply(leftP, rightP, outputP, requestP[1]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_KEYGEN) {
        if (requestP[1] || requestP[2]) return PALM_TLS_ARMLET_ERROR;
        return P256KeyGen(leftP, outputP);
    }
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_MUL2ADD)
        return P256Multiply2Add(leftP, rightP, outputP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_VERIFY)
        return P256Verify(leftP, rightP, outputP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_MAP)
        return P256Map(rightP, outputP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_RSA_PUBLIC_65537)
        return RsaPublic65537(leftP, rightP, outputP, requestP[1], requestP[2]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_ORDER)
        return P256OrderScalars(leftP, outputP);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_VALIDATE)
        return P256Validate(rightP, requestP[1], requestP[2]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_ED25519_FIELD)
        return Ed25519Field(leftP, rightP, outputP, requestP[1], requestP[2]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_P256_FIELD)
        return P256Field(leftP, rightP, outputP, requestP[1], requestP[2]);
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_BASE64_PREFIX) {
        u32 written;
        u32 used = PalmTlsBase64Prefix(ARMLET_POINTER(ReadBigEndian32(leftP)),
            ReadBigEndian32(leftP + 4), ARMLET_POINTER(ReadBigEndian32(leftP + 8)),
            ReadBigEndian32(leftP + 12), &written);
        WriteBigEndian32(outputP, written);
        return used;
    }
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_PEM_PREFIX)
        return PemPrefix(ARMLET_POINTER(ReadBigEndian32(leftP)),
                         ReadBigEndian32(leftP + 4));
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_CERT_ITEMS) {
        if (requestP[1] || requestP[2]) return PALM_TLS_ARMLET_ERROR;
        return CertItems(leftP, outputP);
    }
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_EXTENSIONS) {
        if (requestP[1] || requestP[2]) return PALM_TLS_ARMLET_ERROR;
        return CertExtensions(leftP, outputP);
    }
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_CERT_NAME) {
        if (requestP[1] || requestP[2]) return PALM_TLS_ARMLET_ERROR;
        return CertName(leftP, outputP);
    }
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_TRUST_ITEMS) {
        if (requestP[1] || requestP[2]) return PALM_TLS_ARMLET_ERROR;
        return TrustItems(leftP, outputP);
    }
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_ANCHOR_DATES) {
        if (requestP[1] || requestP[2]) return PALM_TLS_ARMLET_ERROR;
        return AnchorDates(leftP);
    }
#ifndef PALM_ARMLET_HOST_TEST
    if (requestP[3] == PALM_TLS_ARMLET_COMMAND_RSA_MULTIPLY ||
        requestP[3] == PALM_TLS_ARMLET_COMMAND_RSA_REDUCE) {
        const volatile u8 *a = (const volatile u8 *)ReadBigEndian32(leftP + PALM_TLS_ARMLET_RSA_INPUT_A);
        const volatile u8 *b = (const volatile u8 *)ReadBigEndian32(leftP + PALM_TLS_ARMLET_RSA_INPUT_B);
        volatile u8 *out = (volatile u8 *)ReadBigEndian32(leftP + PALM_TLS_ARMLET_RSA_OUTPUT);
        u32 aUsed = ReadBigEndian32(leftP + PALM_TLS_ARMLET_RSA_USED_A);
        u32 bUsed = ReadBigEndian32(leftP + PALM_TLS_ARMLET_RSA_USED_B);
        if (requestP[3] == PALM_TLS_ARMLET_COMMAND_RSA_MULTIPLY)
            return PalmTlsArmletRsaMultiply(a, aUsed, b, bUsed, out);
        return PalmTlsArmletRsaReduce(a, aUsed, b, bUsed, out);
    }
#endif
    if (requestP[3] != PALM_TLS_ARMLET_COMMAND_MULTIPLY)
        return PALM_TLS_ARMLET_ERROR;
    leftUsed = requestP[1];
    rightUsed = requestP[2];
    if (leftUsed + rightUsed >= PALM_TLS_ARMLET_MAX_DIGITS)
        return PALM_TLS_ARMLET_ERROR;
    return MultiplyDigits32(leftP, leftUsed, rightP, rightUsed, outputP, 1U);
}
