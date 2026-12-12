/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include "palm_comba_68k.h"
#include "palm_word_chain_68k.h"
#include "tls_handshake_profile.h"

typedef mp_digit u16;
typedef uint32_t u32;

enum { FIELD_LIMBS = 16 };
typedef struct { u16 v[FIELD_LIMBS]; } Fe256;
typedef struct { Fe256 x, y; } Affine256;
typedef struct { Fe256 x, y, z; } Point256;
typedef struct { Fe256 z, z2, z3; } ProjectiveScale;

_Static_assert(sizeof(mp_digit) == 2 && FP_SIZE >= FIELD_LIMBS,
    "fixed-base P-256 requires the 16-bit TFM layout");

#include "p256_comb_68k.inc"

static const Fe256 kPrime = {{
    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0,
    0, 0, 0, 0, 1, 0, 0xffff, 0xffff
}};
/* Group order n, distinct from the coordinate field prime p. */
static const Fe256 kOrder = {{
    0x2551, 0xfc63, 0xcac2, 0xf3b9, 0x9e84, 0xa717, 0xfaad, 0xbce6,
    0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0xffff, 0xffff
}};
static const Fe256 kZero = {{0}};
static const Fe256 kOne = {{1}};
static const Fe256 kMontgomeryOne = {{
    1, 0, 0, 0, 0, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    0xfffe, 0xffff, 0, 0
}};
/* The coefficient b in Montgomery form. */
static const Fe256 kCurveB = {{
    0xbddf, 0x29c4, 0xdf62, 0xd89c, 0x3090, 0x7884, 0x05cd, 0xacf0,
    0x2ed6, 0xf721, 0x20ab, 0xe5a2, 0x4834, 0x0487, 0x061d, 0xdc30
}};

static u16 IsZero(u16 value)
{
    return (u16)(((u16)(value | (u16)(0U - value)) >> 15) ^ 1U);
}

static u16 FeIsZero(const Fe256 *value)
{
    u16 combined = 0;
    for (unsigned i = 0; i < FIELD_LIMBS; ++i)
        combined |= value->v[i];
    return IsZero(combined);
}

_Static_assert(FIELD_LIMBS == 16, "68000 field carry chains use 16 words");

/* Add p & mask in place and return the final carry as a word mask.
 * The limbs of p, from low to high, are six FFFF, six zeros, one,
 * zero, and two FFFF. */
static u16 AddMaskedPrime(Fe256 *out, u16 mask)
{
    u16 *next = out->v;
    u16 word;
#define ADD_MASKED_LIMBS(count, operand) \
    ".rept " #count "\n\t" \
    "move.w (%[next]),%[word]\n\t" \
    "addx.w %[" #operand "],%[word]\n\t" \
    "move.w %[word],(%[next])+\n\t" \
    ".endr\n\t"
    __asm__ volatile(
        "add.w %[mask],(%[next])+\n\t"
        ADD_MASKED_LIMBS(5, mask)
        ADD_MASKED_LIMBS(6, zero)
        ADD_MASKED_LIMBS(1, one)
        ADD_MASKED_LIMBS(1, zero)
        ADD_MASKED_LIMBS(2, mask)
        "subx.w %[word],%[word]"
        : [next] "+&a"(next), [word] "=&d"(word)
        : [mask] "d"(mask), [zero] "d"((u16)0), [one] "d"((u16)(mask & 1))
        : "cc", "memory");
#undef ADD_MASKED_LIMBS
    return word;
}

/* Input is below 2p. Restore p only when subtraction borrows and the
 * extra input limb did not supply that borrow. */
static void FeReduce(Fe256 *out, const u16 *input, u16 high)
{
    u16 borrow = PalmSubtractWords16(out->v, input, kPrime.v);
    AddMaskedPrime(out, borrow & (u16)(high - 1U));
}

static void FeAdd(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 carry = PalmAddWords16(out->v, left->v, right->v);
    FeReduce(out, out->v, carry & 1U);
}

static void FeSubtract(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 borrow = PalmSubtractWords16(out->v, left->v, right->v);
    AddMaskedPrime(out, borrow);
}

/* Modulo 2^256 the prime is -1 + 2^96 + 2^192 - 2^224.
 * Each signed unit usually changes just one public limb. Propagate a
 * carry or borrow only through the remaining words of this field element. */
#define ADJUST_UNIT(op, offset, following) \
    op "q.w #1," #offset "(%[base])\n\t" \
    "bcc.s 2f\n\t" \
    "lea " #offset "+2(%[base]),%[next]\n\t" \
    "moveq #" #following "-1,%[count]\n\t" \
    "1: " op "q.w #1,(%[next])+\n\t" \
    "dbcc %[count],1b\n\t" \
    "2:\n\t"

#define ADJUST_PRIME(low, middle) \
    ADJUST_UNIT(low, 0, 15) ADJUST_UNIT(middle, 12, 9) \
    ADJUST_UNIT(middle, 24, 3) ADJUST_UNIT(low, 28, 1)

static inline void AdjustPrimePublic(Fe256 *value, bool add)
{
    u16 *next, count;
    if (add) {
        __asm__ volatile(ADJUST_PRIME("sub", "add")
            : [next] "=&a"(next), [count] "=&d"(count) : [base] "a"(value->v) : "cc", "memory");
    }
    else {
        __asm__ volatile(ADJUST_PRIME("add", "sub")
            : [next] "=&a"(next), [count] "=&d"(count) : [base] "a"(value->v) : "cc", "memory");
    }
}

#undef ADJUST_PRIME
#undef ADJUST_UNIT

/* Canonicalize a public value below 2p. A nonzero high indicates a carry. */
static void FeReducePublic(Fe256 *value, u16 high)
{
    if (high == 0) {
        for (unsigned i = FIELD_LIMBS; i-- > 0;) {
            if (value->v[i] < kPrime.v[i])
                return;
            if (value->v[i] > kPrime.v[i])
                break;
        }
    }
    AdjustPrimePublic(value, false);
}

static void FeAddPublic(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 carry = PalmAddWords16(out->v, left->v, right->v);
    FeReducePublic(out, carry);
}

static void FeSubtractPublic(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    if (PalmSubtractWords16(out->v, left->v, right->v))
        AdjustPrimePublic(out, true);
}

/* Shift right by one, bringing in the low bit of high. */
static void FeShiftRight(Fe256 *value, u16 high)
{
    u16 *end = value->v + FIELD_LIMBS;
    __asm__ volatile(
        "lsr.w #1,%[high]\n\t"
        ".rept 16\n\t"
        "roxr.w -(%[end])\n\t"
        ".endr"
        : [end] "+a"(end), [high] "+d"(high) : : "cc", "memory");
}

static void HalfModPublic(Fe256 *out, const Fe256 *x, const Fe256 *modulus)
{
    u16 carry = 0;
    if (x->v[0] & 1U)
        carry = PalmAddWords16(out->v, x->v, modulus->v);
    else if (out != x)
        *out = *x;
    FeShiftRight(out, carry);
}

static void FeThreeHalvesPublic(Fe256 *out, const Fe256 *x)
{
    Fe256 half;
    HalfModPublic(&half, x, &kPrime);
    FeAddPublic(out, x, &half);
}

/* Radix B=2^32 gives p=B^8-B^7+B^6+B^3-1. To cancel digit 0,
 * add it at digits 3, 6 and 8 and subtract it at digit 7. Keep digits
 * 3..7 in registers and rotate their roles. The first five rounds write
 * future multipliers back to the scratch product. After that each
 * retired digit goes directly to the output, least 16-bit word first. */
#define EMIT_DIGIT(a) \
    "swap %%" #a "\n\t" \
    "move.l %%" #a ",(%[dest])+\n\t"
#define SAVE_DIGIT(a) "move.l %%" #a ",-12(%[low])\n\t"
#define CANCEL_DIGIT(a,b,c,d,e,store) \
    "move.l -(%[low]),%[m]\n\t" \
    "add.l %[m],%%" #a "\n\t" \
    "addx.l %[zero],%%" #b "\n\t" \
    "addx.l %[zero],%%" #c "\n\t" \
    "addx.l %[m],%%" #d "\n\t" \
    store(a) \
    "move.l %[m],%%" #a "\n\t" \
    "subx.l %[zero],%%" #a "\n\t" \
    "sub.l %%" #a ",%%" #e "\n\t" \
    "subx.l %[zero],%[m]\n\t" \
    "lsr.w #1,%[pending]\n\t" \
    "move.l -32(%[low]),%%" #a "\n\t" \
    "addx.l %[m],%%" #a "\n\t" \
    "addx.w %[pending],%[pending]\n\t"

/* Specialize the final subtraction for each caller. The public path can
 * stop after inspecting the top word, which is still in a register. */
static inline __attribute__((always_inline)) void ReduceMontgomeryProduct(
    Fe256 *out, u16 *product, bool publicInputs)
{
    u16 *low = product + 2 * FIELD_LIMBS;
    u16 *dest = out->v, pending = 0;
    u16 high = publicInputs ? product[2 * FIELD_LIMBS] : 0;
    u32 m;
    /* Carry out of digit 6 implies m != 0, so m-carry fits.
     * The retired register holds that difference, then digit 8.
     * Carry out of digit 8 is needed at digit 8 of the next round. */
    __asm__ volatile(
        "movem.l -32(%[low]),%%d0-%%d4\n\t"
        CANCEL_DIGIT(d4,d3,d2,d1,d0,SAVE_DIGIT)
        CANCEL_DIGIT(d3,d2,d1,d0,d4,SAVE_DIGIT)
        CANCEL_DIGIT(d2,d1,d0,d4,d3,SAVE_DIGIT)
        CANCEL_DIGIT(d1,d0,d4,d3,d2,SAVE_DIGIT)
        CANCEL_DIGIT(d0,d4,d3,d2,d1,SAVE_DIGIT)
        CANCEL_DIGIT(d4,d3,d2,d1,d0,EMIT_DIGIT)
        CANCEL_DIGIT(d3,d2,d1,d0,d4,EMIT_DIGIT)
        CANCEL_DIGIT(d2,d1,d0,d4,d3,EMIT_DIGIT)
        EMIT_DIGIT(d1) EMIT_DIGIT(d0) EMIT_DIGIT(d4) EMIT_DIGIT(d3) EMIT_DIGIT(d2)
        "move.l %%d2,%[m]"
        : [low] "+&a"(low), [dest] "+&a"(dest),
          [pending] "+&d"(pending), [m] "=&d"(m)
        : [zero] "d"((u32)0) : "d0", "d1", "d2", "d3", "d4", "cc", "memory");
    high += pending;
    if (!publicInputs)
        FeReduce(out, out->v, high);
    else if (high || m == ~(u32)0)
        FeReducePublic(out, high);
}

static void ReducePublicProduct(Fe256 *out, u16 *product)
{
    ReduceMontgomeryProduct(out, product, true);
}

/* For canonical operands the exact product is below p*R. After eight
 * rounds the result is below 2p and needs one masked subtraction. */
static void ReducePrivateProduct(Fe256 *out, u16 *product)
{
    ReduceMontgomeryProduct(out, product, false);
}

static void FeMultiply(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 product[2 * FIELD_LIMBS];
    PalmMultiplyPrivate256(product, left->v, right->v);
    ReducePrivateProduct(out, product);
}

static void FeSquare(Fe256 *out, const Fe256 *value)
{
    u16 product[2 * FIELD_LIMBS];
    PalmSquarePrivate256(product, value->v);
    ReducePrivateProduct(out, product);
}

#undef CANCEL_DIGIT
#undef SAVE_DIGIT
#undef EMIT_DIGIT

enum { HALF_LIMBS = FIELD_LIMBS / 2, HALF_PRODUCT_LIMBS = 2 * HALF_LIMBS };
_Static_assert(HALF_LIMBS == 8, "public Karatsuba kernels use eight-word halves");

/* Return the sign of low - high and write its magnitude. The caller
 * only supplies public coordinates or verification intermediates. */
static bool HalfDifference(u16 *out, const Fe256 *value)
{
    u16 borrow;
    /* Reverse the limb pairs for each long subtraction. The four
     * differences stay in registers through the optional negation. */
    __asm__ volatile(
        "movem.l (%[value]),%%d0-%%d3\n\t"
        ".set .Loffset%=,16\n\t"
        ".irp reg,d0,d1,d2,d3\n\t"
        "move.l .Loffset%=(%[value]),%%d4\n\t"
        "swap %%d4\n\t"
        "swap %%\\reg\n\t"
        ".if .Loffset%= == 16\n\t"
        "sub.l %%d4,%%\\reg\n\t"
        ".else\n\t"
        "subx.l %%d4,%%\\reg\n\t"
        ".endif\n\t"
        ".set .Loffset%=,.Loffset%=+4\n\t"
        ".endr\n\t"
        "subx.w %[borrow],%[borrow]\n\t"
        "bcc.s 1f\n\t"
        "neg.l %%d0\n\t"
        "negx.l %%d1\n\t"
        "negx.l %%d2\n\t"
        "negx.l %%d3\n\t"
        "1: swap %%d0\n\t"
        "swap %%d1\n\t"
        "swap %%d2\n\t"
        "swap %%d3\n\t"
        "movem.l %%d0-%%d3,(%[out])"
        : [borrow] "=&d"(borrow)
        : [out] "a"(out), [value] "a"(value->v)
        : "d0", "d1", "d2", "d3", "d4", "cc", "memory");
    return borrow != 0;
}

/* Exact Karatsuba products are big-endian, so the 68000 can carry through
 * eight native longs with the memory-to-memory form of ADDX. */
#define PRODUCT_CHAIN(op) \
    "add.w %[carry],%[carry]\n\t" \
    ".rept 8\n\t" \
    op "x.l -(%[src]),-(%[dest])\n\t" \
    ".endr\n\t" \
    "subx.w %[carry],%[carry]"

static inline u16 AddProduct256(u16 *destEnd, const u16 *srcEnd)
{
    u16 carry = 0;
    __asm__ volatile(PRODUCT_CHAIN("add")
        : [src] "+&a"(srcEnd), [dest] "+&a"(destEnd), [carry] "+d"(carry) : : "cc", "memory");
    return carry & 1U;
}

static inline u16 SubtractProduct256(u16 *destEnd, const u16 *srcEnd)
{
    u16 carry = 0;
    __asm__ volatile(PRODUCT_CHAIN("sub")
        : [src] "+&a"(srcEnd), [dest] "+&a"(destEnd), [carry] "+d"(carry) : : "cc", "memory");
    return carry & 1U;
}

#undef PRODUCT_CHAIN

/* With B=2^128, the coefficient of B is low + high +/- difference.
 * For the minus sign, accumulate its negative in place. The two borrows
 * restore the high words when subtracting that residue from the product. */
static void CombineHalfProducts(u16 *product, u16 *middle, bool subtract)
{
    u16 *lowEnd = product + 2 * FIELD_LIMBS;
    u16 *highEnd = product + FIELD_LIMBS;
    u16 *middleEnd = middle + FIELD_LIMBS;
    u16 high;
    if (subtract) {
        high = SubtractProduct256(middleEnd, lowEnd);
        high += SubtractProduct256(middleEnd, highEnd);
        high -= SubtractProduct256(lowEnd - HALF_LIMBS, middleEnd);
    }
    else {
        high = AddProduct256(middleEnd, lowEnd);
        high += AddProduct256(middleEnd, highEnd);
        high += AddProduct256(lowEnd - HALF_LIMBS, middleEnd);
    }
    u16 *dest = product + HALF_LIMBS;
    while (high) {
        u32 word = (u32)*--dest + high;
        *dest = (u16)word;
        high = (u16)(word >> 16);
    }
}

/* With 16-bit limbs a,b,c,d and w,x,y,z (least significant first),
 * accumulate the odd columns in three longs, shift once by 16 bits,
 * then add the even columns. MOVE and MULU preserve X between ADDX
 * instructions. The result is in native big-endian order. */
#define PRODUCT_WORD(lhs, rhs, dst) \
    "move.w " lhs "," dst "\n\t" \
    "mulu.w " rhs "," dst "\n\t"
#define ADD_PRODUCT(lhs, rhs, op, dst) \
    PRODUCT_WORD(lhs, rhs, "%%d4") \
    op ".l %%d4," dst "\n\t"

static inline __attribute__((always_inline)) void MultiplyPublic64(
    u16 *out, const u16 *left, const u16 *right)
{
    /* Keep a,b,c,d in left,a2,a3,a4 and x,y,z in d5,d6,d7. Read w
     * through right, leaving d4 for products and d0:d1:d2:d3 for the sum. */
    __asm__ volatile(
        "movem.w 2(%[left]),%%a2-%%a4\n\t"
        "movea.w (%[left]),%[left]\n\t"
        "movem.w 2(%[right]),%%d5-%%d7\n\t"
        /* ax, az+by+cx, cz. The top product has room for both carries. */
        PRODUCT_WORD("%[left]", "%%d5", "%%d3")
        PRODUCT_WORD("%[left]", "%%d7", "%%d2")
        PRODUCT_WORD("%%a3", "%%d7", "%%d1")
        "moveq #0,%%d0\n\t"
        ADD_PRODUCT("%%a2", "%%d6", "add", "%%d2")
        "addx.l %%d0,%%d1\n\t"
        ADD_PRODUCT("%%a3", "%%d5", "add", "%%d2")
        "addx.l %%d0,%%d1\n\t"
        /* Add bw, dw, dy, retaining the carry above bit 95. */
        ADD_PRODUCT("%%a2", "(%[right])", "add", "%%d3")
        ADD_PRODUCT("%%a4", "(%[right])", "addx", "%%d2")
        ADD_PRODUCT("%%a4", "%%d6", "addx", "%%d1")
        "addx.l %%d0,%%d0\n\t"
        "swap %%d0\n\t"
        "swap %%d1\n\t"
        "swap %%d2\n\t"
        "swap %%d3\n\t"
        "move.w %%d1,%%d0\n\t"
        "move.w %%d2,%%d1\n\t"
        "move.w %%d3,%%d2\n\t"
        "clr.w %%d3\n\t"
        /* Even columns: aw, ay+bx+cw, bz+cy+dx, dz. */
        ADD_PRODUCT("%%a3", "(%[right])", "add", "%%d2")
        ADD_PRODUCT("%%a4", "%%d5", "addx", "%%d1")
        "moveq #0,%%d4\n\t"
        "addx.l %%d4,%%d0\n\t"
        ADD_PRODUCT("%%a2", "%%d5", "add", "%%d2")
        ADD_PRODUCT("%%a3", "%%d6", "addx", "%%d1")
        "moveq #0,%%d4\n\t"
        "addx.l %%d4,%%d0\n\t"
        ADD_PRODUCT("%[left]", "(%[right])", "add", "%%d3")
        ADD_PRODUCT("%[left]", "%%d6", "addx", "%%d2")
        ADD_PRODUCT("%%a2", "%%d7", "addx", "%%d1")
        ADD_PRODUCT("%%a4", "%%d7", "addx", "%%d0")
        "movem.l %%d0-%%d3,(%[out])"
        : [left] "+&a"(left)
        : [out] "a"(out), [right] "a"(right)
        : "a2", "a3", "a4", "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7",
          "cc", "memory");
}

#undef ADD_PRODUCT
#undef PRODUCT_WORD

/* Reverse each limb pair around the native-long subtraction. */
static inline __attribute__((always_inline)) bool QuarterDifference(
    u16 *out, const u16 *in)
{
    u32 a, b, t;
    u16 sign;
    __asm__ volatile(
        "move.l (%[in]),%[a]\n\t"
        "move.l 4(%[in]),%[b]\n\t"
        "swap %[a]\n\t"
        "swap %[b]\n\t"
        "move.l 8(%[in]),%[t]\n\t"
        "swap %[t]\n\t"
        "sub.l %[t],%[a]\n\t"
        "move.l 12(%[in]),%[t]\n\t"
        "swap %[t]\n\t"
        "subx.l %[t],%[b]\n\t"
        "subx.w %[sign],%[sign]\n\t"
        "bcc.s 1f\n\t"
        "neg.l %[a]\n\t"
        "negx.l %[b]\n\t"
        "1: swap %[a]\n\t"
        "swap %[b]\n\t"
        "move.l %[a],(%[out])\n\t"
        "move.l %[b],4(%[out])"
        : [a] "=&d"(a), [b] "=&d"(b), [t] "=&d"(t), [sign] "=&d"(sign)
        : [out] "a"(out), [in] "a"(in) : "cc", "memory");
    return sign != 0;
}

/* Add lowProduct + highProduct +/- the difference product at bit 64. */
static inline __attribute__((always_inline)) void CombineQuarterProducts(
    u16 *out, const u16 *middle, bool addDifference)
{
    u32 high, tmp;
    __asm__ volatile(
        "movem.l (%[mid]),%%d1-%%d4\n\t"
        "moveq #0,%[high]\n\t"
        "tst.w %[sign]\n\t"
        "bne.s 1f\n\t"
        "neg.l %%d4\n\t"
        "negx.l %%d3\n\t"
        "negx.l %%d2\n\t"
        "negx.l %%d1\n\t"
        "subx.w %[high],%[high]\n\t"
        "1: move.l 28(%[out]),%[tmp]\n\t"
        "add.l %[tmp],%%d4\n\t"
        "move.l 24(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d3\n\t"
        "move.l 20(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d2\n\t"
        "move.l 16(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d1\n\t"
        "addx.w %[zero],%[high]\n\t"
        "add.l 12(%[out]),%%d4\n\t"
        "move.l 8(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d3\n\t"
        "move.l 4(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d2\n\t"
        "move.l (%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d1\n\t"
        "addx.w %[zero],%[high]\n\t"
        "add.l 20(%[out]),%%d4\n\t"
        "move.l 16(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d3\n\t"
        "move.l 12(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d2\n\t"
        "move.l 8(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d1\n\t"
        "addx.w %[zero],%[high]\n\t"
        "movem.l %%d1-%%d4,8(%[out])\n\t"
        "add.l %[high],4(%[out])\n\t"
        "bcc.s 2f\n\t"
        "addq.l #1,(%[out])\n\t"
        "2:"
        : [high] "=&d"(high), [tmp] "=&d"(tmp)
        : [out] "a"(out), [mid] "a"(middle),
          [sign] "d"((u16)addDifference), [zero] "d"((u32)0)
        : "d1", "d2", "d3", "d4", "cc", "memory");
}

/* With B=2^64, multiply each end and the signed differences. The middle
 * coefficient is lowProduct + highProduct - (lowA-highA)*(lowB-highB).
 * Its carries continue into the top quarter of the 256-bit result. */
static void MultiplyPublic128(u16 *out, const u16 *left, const u16 *right)
{
    u16 middle[8], leftDiff[4], rightDiff[4];
    bool leftNegative = QuarterDifference(leftDiff, left);
    bool rightNegative = QuarterDifference(rightDiff, right);
    MultiplyPublic64(out + 8, left, right);
    MultiplyPublic64(out, left + 4, right + 4);
    MultiplyPublic64(middle, leftDiff, rightDiff);

    CombineQuarterProducts(out, middle, leftNegative != rightNegative);
}

/* For 16-bit limbs a,b,c,d and L=2^32, the cross terms sum to
 * 2^16*(ab + (ad+bc)*L + cd*L^2) + ac*L + bd*L^2.
 * Double this sum once, then add a^2, b^2, c^2 and d^2. */
static inline __attribute__((always_inline)) void SquarePublic64(
    u16 *out, const u16 *value)
{
    __asm__ volatile(
        "movem.w (%[value]),%%d4-%%d7\n\t"
        "move.w %%d4,%%d3\n\t"
        "mulu.w %%d5,%%d3\n\t"
        "move.w %%d4,%%d2\n\t"
        "mulu.w %%d7,%%d2\n\t"
        "move.w %%d6,%%d1\n\t"
        "mulu.w %%d7,%%d1\n\t"
        "move.w %%d5,%%d0\n\t"
        "mulu.w %%d6,%%d0\n\t"
        "add.l %%d0,%%d2\n\t"
        "moveq #0,%%d0\n\t"
        "addx.l %%d0,%%d1\n\t"
        /* Shift the three odd columns left by 16 bits. */
        "swap %%d3\n\t"
        "swap %%d2\n\t"
        "swap %%d1\n\t"
        "move.w %%d1,%%d0\n\t"
        "move.w %%d2,%%d1\n\t"
        "move.w %%d3,%%d2\n\t"
        "clr.w %%d3\n\t"
        /* Add the even columns before doubling the cross terms. */
        "mulu.w %%d6,%%d4\n\t"
        "mulu.w %%d7,%%d5\n\t"
        "add.l %%d4,%%d2\n\t"
        "addx.l %%d5,%%d1\n\t"
        "moveq #0,%%d4\n\t"
        "addx.l %%d4,%%d0\n\t"
        "add.l %%d3,%%d3\n\t"
        "addx.l %%d2,%%d2\n\t"
        "addx.l %%d1,%%d1\n\t"
        "addx.l %%d0,%%d0\n\t"
        "movem.w (%[value]),%%d4-%%d5\n\t"
        "mulu.w %%d4,%%d4\n\t"
        "mulu.w %%d5,%%d5\n\t"
        "mulu.w %%d6,%%d6\n\t"
        "mulu.w %%d7,%%d7\n\t"
        "add.l %%d4,%%d3\n\t"
        "addx.l %%d5,%%d2\n\t"
        "addx.l %%d6,%%d1\n\t"
        "addx.l %%d7,%%d0\n\t"
        "movem.l %%d0-%%d3,(%[out])"
        : : [value] "a"(value), [out] "a"(out)
        : "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "cc", "memory");
}

static void SquarePublic128(u16 *out, const u16 *value)
{
    u16 middle[8], difference[4];
    QuarterDifference(difference, value);
    SquarePublic64(out + 8, value);
    SquarePublic64(out, value + 4);
    SquarePublic64(middle, difference);
    CombineQuarterProducts(out, middle, false);
}

static void FeMultiplyPublic(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 product[2 * FIELD_LIMBS + 1], middle[HALF_PRODUCT_LIMBS];
    u16 leftDiff[HALF_LIMBS], rightDiff[HALF_LIMBS];
    bool leftNegative = HalfDifference(leftDiff, left);
    bool rightNegative = HalfDifference(rightDiff, right);
    MultiplyPublic128(product + FIELD_LIMBS, left->v, right->v);
    MultiplyPublic128(product, left->v + HALF_LIMBS, right->v + HALF_LIMBS);
    MultiplyPublic128(middle, leftDiff, rightDiff);
    product[2 * FIELD_LIMBS] = 0;
    CombineHalfProducts(product, middle, leftNegative == rightNegative);
    ReducePublicProduct(out, product);
}

static void FeSquarePublic(Fe256 *out, const Fe256 *value)
{
    u16 product[2 * FIELD_LIMBS + 1], middle[HALF_PRODUCT_LIMBS];
    u16 difference[HALF_LIMBS];
    HalfDifference(difference, value);
    SquarePublic128(product + FIELD_LIMBS, value->v);
    SquarePublic128(product, value->v + HALF_LIMBS);
    SquarePublic128(middle, difference);
    product[2 * FIELD_LIMBS] = 0;
    CombineHalfProducts(product, middle, true);
    ReducePublicProduct(out, product);
}

#include "p256_inverse.inc"

/* Compile separate point operations for private and public operands. */
typedef void (*FieldBinary)(Fe256 *, const Fe256 *, const Fe256 *);
typedef void (*FieldSquare)(Fe256 *, const Fe256 *);

/* Both point formulas already have u^2 and v^2. Recover uv from
 * (u+v)^2 - u^2 - v^2 = 2uv, keeping the same Jacobian scale.
 * The modular half and the square here are for public operands only. */
static void SetZPublic(Fe256 *z, const Fe256 *u, const Fe256 *v,
    const Fe256 *u2, const Fe256 *v2)
{
    FeAddPublic(z, u, v);
    FeSquarePublic(z, z);
    FeSubtractPublic(z, z, u2);
    FeSubtractPublic(z, z, v2);
    HalfModPublic(z, z, &kPrime);
}

/* Double in Jacobian coordinates for a=-3. The output can alias the input. */
static inline __attribute__((always_inline)) void PointDoubleWith(Point256 *point,
    FieldBinary multiply, FieldSquare square, bool publicInputs, Affine256 *sameZ)
{
    Fe256 delta, gamma, beta, alpha, temporary;
    FieldBinary add = publicInputs ? FeAddPublic : FeAdd;
    FieldBinary subtract = publicInputs ? FeSubtractPublic : FeSubtract;
    square(&delta, &point->z);
    square(&gamma, &point->y);
    if (publicInputs)
        SetZPublic(&point->z, &point->y, &point->z, &gamma, &delta);
    multiply(&beta, &point->x, &gamma);
    subtract(&temporary, &point->x, &delta);
    add(&delta, &point->x, &delta);
    multiply(&temporary, &temporary, &delta);
    if (!publicInputs)
        multiply(&point->z, &point->y, &point->z);
    /* Use Z'=YZ, half the usual Jacobian Z. X' is scaled by 1/4
     * and Y' by 1/8, giving alpha=3*(X^2-Z^4)/2 and beta=X*Y^2. */
    if (publicInputs) {
        FeThreeHalvesPublic(&alpha, &temporary);
    }
    else {
        /* Halve t by shifting t + (t odd ? p : 0), including its 257th
         * bit. Always run the full carry chain for private inputs. */
        u16 mask = (u16)(0U - (temporary.v[0] & 1U));
        alpha = temporary;
        FeShiftRight(&alpha, AddMaskedPrime(&alpha, mask));
        FeAdd(&alpha, &alpha, &temporary);
    }
    square(&point->x, &alpha);
    subtract(&point->x, &point->x, &beta);
    subtract(&point->x, &point->x, &beta);
    subtract(&temporary, &beta, &point->x);
    multiply(&point->y, &alpha, &temporary);
    square(&temporary, &gamma);
    if (sameZ) {
        /* With Z'=YZ, these are the original point's X and Y at Z'. */
        sameZ->x = beta;
        sameZ->y = temporary;
    }
    subtract(&point->y, &point->y, &temporary);
}

static void PointDouble(Point256 *point)
{
    PointDoubleWith(point, FeMultiply, FeSquare, false, NULL);
}

static void PointDoublePublic(Point256 *point)
{
    PointDoubleWith(point, FeMultiplyPublic, FeSquarePublic, true, NULL);
}

static void SelectMixed(Fe256 *out, const volatile Fe256 *sum,
    const volatile Fe256 *initial, u16 keep, u16 add, u16 start)
{
    for (unsigned i = 0; i < FIELD_LIMBS; ++i)
        out->v[i] = (out->v[i] & keep) | (sum->v[i] & add) | (initial->v[i] & start);
}

/* The private schedule guarantees distinct, non-opposite finite operands.
 * Public verification handles equal and opposite points explicitly. */
static inline __attribute__((always_inline)) void PointMixedSumWith(Point256 *sum,
    const Point256 *point, const Affine256 *affine, FieldBinary multiply,
    FieldSquare square, bool publicInputs)
{
    Fe256 z2, h, r, h2, h3, v, temporary;
    FieldBinary subtract = publicInputs ? FeSubtractPublic : FeSubtract;
    square(&z2, &point->z);
    multiply(&h, &affine->x, &z2);
    multiply(&temporary, &point->z, &z2);
    multiply(&r, &affine->y, &temporary);
    subtract(&h, &h, &point->x);
    subtract(&r, &r, &point->y);
    if (publicInputs && FeIsZero(&h)) {
        if (FeIsZero(&r)) {
            *sum = *point;
            PointDoublePublic(sum);
        }
        else {
            memset(sum, 0, sizeof(*sum));
        }
        return;
    }
    square(&h2, &h);
    if (publicInputs)
        SetZPublic(&sum->z, &point->z, &h, &z2, &h2);
    multiply(&h3, &h, &h2);
    multiply(&v, &point->x, &h2);
    square(&sum->x, &r);
    subtract(&sum->x, &sum->x, &h3);
    subtract(&sum->x, &sum->x, &v);
    subtract(&sum->x, &sum->x, &v);
    subtract(&temporary, &v, &sum->x);
    multiply(&h2, &point->y, &h3);
    multiply(&sum->y, &r, &temporary);
    subtract(&sum->y, &sum->y, &h2);
    if (!publicInputs)
        multiply(&sum->z, &point->z, &h);
}

static void PointMixedSumPublic(Point256 *sum, const Point256 *point,
    const Affine256 *affine)
{
    PointMixedSumWith(sum, point, affine, FeMultiplyPublic, FeSquarePublic, true);
}

/* Share the private formula between the generator and peer schedules.
 * X, Y and Z are each consumed before the corresponding output store. */
static void PointMixedSumPrivate(Point256 *sum, const Point256 *point,
    const Affine256 *affine)
{
    PointMixedSumWith(sum, point, affine, FeMultiply, FeSquare, false);
}

/* The processed scalar bits and the new digit occupy disjoint positions
 * in the peer window. Their sum is below the group order, so real finite
 * additions can neither double nor cancel. Starting from infinity uses
 * the same formula and selects the blinded table point instead. */
static void PointAddDigit(Point256 *point, const Affine256 *affine, u16 apply,
    const ProjectiveScale *scale)
{
    Point256 sum;
    Fe256 x, y;
    u16 start = (u16)(0U - (apply & FeIsZero(&point->z)));
    u16 keep = (u16)(apply - 1U);
    u16 add = (u16)~(keep | start);
    PointMixedSumPrivate(&sum, point, affine);
    FeMultiply(&x, &affine->x, &scale->z2);
    FeMultiply(&y, &affine->y, &scale->z3);
    SelectMixed(&point->x, &sum.x, &x, keep, add, start);
    SelectMixed(&point->y, &sum.y, &y, keep, add, start);
    SelectMixed(&point->z, &sum.z, &scale->z, keep, add, start);
}

/* Both tables start each row with X and Y. Scan that entire prefix
 * in 32-bit chunks, skipping the peer table's normalized Z. */
static void SelectAffine(Affine256 *selected, const volatile void *table,
    unsigned rows, unsigned stride, u16 digit)
{
    _Static_assert(sizeof(Affine256) == 16 * sizeof(u32) &&
        sizeof(Point256) == sizeof(Affine256) + sizeof(Fe256), "68K point layout");
    const volatile uint8_t *entry = table;
    memset(selected, 0, sizeof(*selected));
    digit |= IsZero(digit); /* The first row is the dummy for digit zero. */
    for (u16 row = 1; row <= rows; ++row, entry += stride) {
        const volatile uint8_t *src = entry;
        Affine256 *dest = selected;
        u32 word, mask = 0UL - IsZero(row ^ digit);
        __asm__ volatile(
            ".rept 16\n\t"
            "move.l (%[src])+,%[word]\n\t"
            "and.l %[mask],%[word]\n\t"
            "or.l %[word],(%[dest])+\n\t"
            ".endr"
            : [src] "+&a"(src), [dest] "+&a"(dest), [word] "=&d"(word)
            : [mask] "d"(mask) : "cc", "memory");
    }
}

static void StoreCoordinate(mp_int *out, const Fe256 *value)
{
    u16 used = 0;
    memset(out, 0, sizeof(*out));
    for (unsigned i = 0; i < FIELD_LIMBS; ++i) {
        out->dp[i] = value->v[i];
        u16 mask = (u16)(IsZero(value->v[i]) - 1U);
        used ^= (used ^ (i + 1)) & mask;
    }
    out->used = (int)used;
}

static void LoadInteger(Fe256 *out, const mp_int *value)
{
    for (unsigned i = 0; i < FIELD_LIMBS; ++i)
        out->v[i] = value->dp[i];
}

static void LoadPublicMontgomery(Fe256 *out, const mp_int *value)
{
    LoadInteger(out, value);
    FeMultiplyPublic(out, out, &kMontgomerySquare);
}

static void PrepareScale(ProjectiveScale *scale, const mp_int *randomizer)
{
    LoadInteger(&scale->z, randomizer);
    FeMultiply(&scale->z, &scale->z, &kMontgomerySquare);
    FeSquare(&scale->z2, &scale->z);
    FeMultiply(&scale->z3, &scale->z2, &scale->z);
}

static void ClearSecret(void *memory, unsigned size)
{
    volatile unsigned char *bytes = memory;
    for (unsigned i = 0; i < size; ++i)
        bytes[i] = 0;
}

/* Select v or modulus-v without branching. A finite P-256 point has
 * nonzero Y, so p-Y is already canonical. */
static void ConditionalNegate(Fe256 *value, const Fe256 *modulus, u16 mask,
    Fe256 *difference)
{
    PalmSubtractWords16(difference->v, modulus->v, value->v);
    for (unsigned i = 0; i < FIELD_LIMBS; ++i)
        value->v[i] ^= (value->v[i] ^ difference->v[i]) & mask;
}

_Static_assert(P256_COMB_WIDTH == 7 && P256_COMB_WINDOWS == 37 &&
    P256_COMB_DIGITS == 64, "signed comb layout and exceptional-point bounds");

/* Give 2^258 a positive sign. Every lower 2^i gets a positive sign
 * iff bit i+1 of odd K is set. The sum is 1 + 2*floor(K/2) = K.
 * Only positive top teeth are stored. Complementing all seven signs
 * selects the opposite point, with the same X and negated Y. */
static u16 GeneratorCombRow(const Fe256 *odd, unsigned window, u16 *negative)
{
    u16 digit = 0;
    for (unsigned tooth = 0; tooth < P256_COMB_WIDTH; ++tooth) {
        unsigned bit = 1 + window + tooth * P256_COMB_WINDOWS;
        u16 positive = bit < 256 ? (odd->v[bit / 16] >> (bit % 16)) & 1U :
                                   (bit == 259);
        digit |= positive << tooth;
    }
    *negative = (digit >> (P256_COMB_WIDTH - 1)) - 1U;
    return (digit ^ *negative) & (P256_COMB_DIGITS - 1);
}

/* wolfSSL supplies a scalar in [1,n-1] and a random nonzero field element.
 * The caller may supply pub->z as the blinding input. */
void PalmTlsP256MakePublic(const mp_int *scalar, const mp_int *randomizer,
    ecc_point *pub)
{
    struct {
        Point256 point;
        Affine256 selected;
        ProjectiveScale scale;
        Fe256 squared, cubed, inverse;
    } work;

    /* Reuse the map's scratch until the last addition. For even k, use
     * the odd scalar n-k and negate the result. */
    Fe256 *odd = &work.inverse;
    LoadInteger(odd, scalar);
    u16 negate = (odd->v[0] & 1U) - 1U;
    ConditionalNegate(odd, &kOrder, negate, &work.squared);
    PrepareScale(&work.scale, randomizer);

    for (int window = P256_COMB_WINDOWS - 1; window >= 0; --window) {
        u16 negative;
        u16 row = GeneratorCombRow(odd, (unsigned)window, &negative);
        SelectAffine(&work.selected, kGeneratorComb, P256_COMB_DIGITS,
            sizeof(Affine256), row + 1U);
        ConditionalNegate(&work.selected.y, &kPrime, negative, &work.squared);
        if (window == P256_COMB_WINDOWS - 1) {
            FeMultiply(&work.point.x, &work.selected.x, &work.scale.z2);
            FeMultiply(&work.point.y, &work.selected.y, &work.scale.z3);
            work.point.z = work.scale.z;
        }
        else {
            /* Both A+D and A-D retain the leading +2^258 before
             * scaling by 2^-window. For windows >= 4 each is below
             * 2^255. At 1..3 the fixed top signs sum to 2^254 after
             * scaling, with smaller terms below 2^254 in magnitude.
             * At zero A+D = K. Flipping D toggles bits 1+37*i of K,
             * so A-D = n would imply K > n (bit 223 of n is clear). */
            PointDouble(&work.point);
            PointMixedSumPrivate(&work.point, &work.point, &work.selected);
        }
    }
    ConditionalNegate(&work.point.y, &kPrime, negate, &work.squared);

    FeInverse(&work.inverse, &work.point.z);
    FeSquare(&work.squared, &work.inverse);
    /* Convert Z^-2 once so both coordinate products leave Montgomery form. */
    FeMultiply(&work.squared, &work.squared, &kOne);
    FeMultiply(&work.cubed, &work.squared, &work.inverse);
    FeMultiply(&work.point.x, &work.point.x, &work.squared);
    FeMultiply(&work.point.y, &work.point.y, &work.cubed);
    StoreCoordinate(pub->x, &work.point.x);
    StoreCoordinate(pub->y, &work.point.y);
    StoreCoordinate(pub->z, &kOne);

    ClearSecret(&work, sizeof(work));
}

enum { WINDOW_BITS = 4, WINDOW_POINTS = (1 << WINDOW_BITS) - 1 };

static u16 IsCanonical(const mp_int *value, const u16 *limit)
{
    u32 borrow = 0;
    for (unsigned i = 0; i < FIELD_LIMBS; ++i) {
        u32 word = (u32)value->dp[i] - limit[i] - borrow;
        borrow = word >> 31;
    }
    return (u16)borrow & (value->sign == MP_ZPOS) & (value->used <= FIELD_LIMBS);
}

static int LoadPeer(Affine256 *affine, const ecc_point *peer)
{
    Fe256 lhs, rhs, term;
    if (!IsCanonical(peer->x, kPrime.v) || !IsCanonical(peer->y, kPrime.v))
        return IS_POINT_E;
    if (peer->x->used == 0 && peer->y->used == 0)
        return ECC_INF_E;

    LoadPublicMontgomery(&affine->x, peer->x);
    LoadPublicMontgomery(&affine->y, peer->y);
    FeSquarePublic(&lhs, &affine->y);
    FeSquarePublic(&term, &affine->x);
    FeMultiplyPublic(&rhs, &term, &affine->x);
    FeSubtract(&rhs, &rhs, &affine->x);
    FeSubtract(&rhs, &rhs, &affine->x);
    FeSubtract(&rhs, &rhs, &affine->x);
    FeAdd(&rhs, &rhs, &kCurveB);
    FeSubtract(&term, &lhs, &rhs);
    /* P-256 has cofactor one, so a finite curve point has order n. */
    return FeIsZero(&term) ? MP_OKAY : IS_POINT_E;
}

/* Variable-time binary GCD for public inputs only. For either P-256
 * prime modulus maintain a*t = u*scale and b*t = v*scale modulo it.
 * When u and v meet at 1, a is scale/t. */
static int InverseScaledPublic(Fe256 *out, const Fe256 *t,
    const Fe256 *modulus, const Fe256 *scale)
{
    if (FeIsZero(t))
        return MP_VAL;
    Fe256 u = *t, v = *modulus, a = *scale, b = kZero;
    for (;;) {
        while (!(u.v[0] & 1U)) {
            FeShiftRight(&u, 0);
            HalfModPublic(&a, &a, modulus);
        }
        while (!(v.v[0] & 1U)) {
            FeShiftRight(&v, 0);
            HalfModPublic(&b, &b, modulus);
        }
        unsigned i = FIELD_LIMBS;
        while (i && u.v[i - 1] == v.v[i - 1])
            --i;
        if (!i) {
            *out = a;
            return MP_OKAY;
        }
        if (u.v[i - 1] > v.v[i - 1]) {
            PalmSubtractWords16(u.v, u.v, v.v);
            if (PalmSubtractWords16(a.v, a.v, b.v))
                PalmAddWords16(a.v, a.v, modulus->v);
        }
        else {
            PalmSubtractWords16(v.v, v.v, u.v);
            if (PalmSubtractWords16(b.v, b.v, a.v))
                PalmAddWords16(b.v, b.v, modulus->v);
        }
    }
}

/* For a coordinate t=xR, the inverse must remain in Montgomery form. */
static __attribute__((noinline)) int FeInversePublic(Fe256 *out, const Fe256 *t)
{
    return InverseScaledPublic(out, t, &kPrime, &kMontgomerySquare);
}

/* ECDSA verification only. wolfSSL has checked r and s and truncated the
 * digest to the order's bit length. Seed the inverse with R mod n so that
 * the two Montgomery reductions return ordinary scalars e/s and r/s.
 * Even if e >= n, e < R and the scaled inverse is below n, so e*w < nR.
 * The existing 16-limb TFM kernels stage their products before writing
 * aliased outputs. The digest becomes u1, and u2 first holds w. */
int PalmTlsP256VerifyScalars(mp_int *digest, mp_int *r, const mp_int *s,
    mp_int *order, mp_int *u2)
{
    Fe256 input, scale, inverse;
    mp_digit rho;
    if (order->used != FIELD_LIMBS || order->sign != MP_ZPOS ||
        memcmp(order->dp, kOrder.v, sizeof(kOrder.v)) != 0 ||
        digest->sign != MP_ZPOS || (unsigned)digest->used > FIELD_LIMBS ||
        r->used <= 0 || !IsCanonical(r, kOrder.v) ||
        s->used <= 0 || !IsCanonical(s, kOrder.v))
        return MP_VAL;

    LoadInteger(&input, s);
    PalmSubtractWords16(scale.v, kZero.v, kOrder.v); /* 2^256 - n */
    int err = InverseScaledPublic(&inverse, &input, &kOrder, &scale);
    if (err == MP_OKAY)
        err = mp_montgomery_setup(order, &rho);
    if (err != MP_OKAY)
        return err;
    StoreCoordinate(u2, &inverse);
    err = mp_mul(digest, u2, digest);
    if (err == MP_OKAY)
        err = mp_montgomery_reduce(digest, order, rho);
    if (err == MP_OKAY)
        err = mp_mul(r, u2, u2);
    if (err == MP_OKAY)
        err = mp_montgomery_reduce(u2, order, rho);
    return err;
}

/* Walk the prefix products backward. On entry reciprocal is the inverse
 * of the product through this Z, on exit it is the inverse through the
 * preceding Z. The first entry has no preceding product. */
static void NormalizePublicXY(Fe256 *x, Fe256 *y, const Fe256 *z, Fe256 *reciprocal,
    const Fe256 *preceding)
{
    Fe256 inverse = *reciprocal, power;
    if (preceding) {
        FeMultiplyPublic(&inverse, reciprocal, preceding);
        FeMultiplyPublic(reciprocal, reciprocal, z);
    }
    FeSquarePublic(&power, &inverse);
    FeMultiplyPublic(x, x, &power);
    FeMultiplyPublic(&power, &power, &inverse);
    FeMultiplyPublic(y, y, &power);
}

/* Normalize count finite public points using one inverse. */
static int NormalizePublicPoints(Point256 *data, unsigned count, Fe256 *products)
{
    Fe256 reciprocal;
    products[0] = data[0].z;
    for (unsigned i = 1; i < count; ++i)
        FeMultiplyPublic(&products[i], &products[i - 1], &data[i].z);
    int err = FeInversePublic(&reciprocal, &products[count - 1]);
    if (err != MP_OKAY)
        return err;
    for (unsigned i = count; i-- > 0;) {
        NormalizePublicXY(&data[i].x, &data[i].y, &data[i].z, &reciprocal,
            i ? &products[i - 1] : NULL);
        data[i].z = kMontgomeryOne;
    }
    return MP_OKAY;
}

static int BuildPeerTable(Point256 *table, const Affine256 *peer)
{
    Fe256 products[WINDOW_POINTS - 1];
    table[0] = (Point256){peer->x, peer->y, kMontgomeryOne};
    for (unsigned i = 1; i < WINDOW_POINTS; i += 2) {
        table[i] = table[i / 2];
        PointDoublePublic(&table[i]);
        PointMixedSumPublic(&table[i + 1], &table[i], peer);
    }
    return NormalizePublicPoints(table + 1, WINDOW_POINTS - 1, products);
}

/* The wolfSSL caller supplies an affine peer, fresh randomizer in scratch->z,
 * and room for 32 output bytes. The finite shared point contributes only X. */
int PalmTlsP256Agree(const mp_int *scalar, const ecc_point *peer,
    const mp_int *order, mp_int *modulus, ecc_point *scratch, byte *out)
{
    (void)modulus; /* The native field uses the fixed P-256 prime. */
    Point256 table[WINDOW_POINTS];
    struct {
        Affine256 selected;
        Point256 point;
        ProjectiveScale scale;
        Fe256 inverse;
    } work;

    if (!IsCanonical(scalar, order->dp) || scalar->used == 0)
        return ECC_PRIV_KEY_E;

    PalmTlsEcdheProfileEnter(palmTlsEcdheValidate);
    int err = LoadPeer(&work.selected, peer);
    PalmTlsEcdheProfileLeave();
    if (err != MP_OKAY)
        return err;

    PalmTlsEcdheProfileEnter(palmTlsEcdheMultiply);
    err = BuildPeerTable(table, &work.selected);
    if (err != MP_OKAY) {
        PalmTlsEcdheProfileLeave();
        return err;
    }
    PrepareScale(&work.scale, scratch->z);
    memset(&work.point, 0, sizeof(work.point));
    for (int window = FIELD_LIMBS * 16 / WINDOW_BITS - 1; window >= 0; --window) {
        u16 digit = (scalar->dp[window / 4] >> (WINDOW_BITS * (window % 4))) & WINDOW_POINTS;
        for (unsigned i = 0; i < WINDOW_BITS; ++i)
            PointDouble(&work.point);
        SelectAffine(&work.selected, table, WINDOW_POINTS, sizeof(Point256), digit);
        PointAddDigit(&work.point, &work.selected, IsZero(digit) ^ 1U, &work.scale);
    }
    PalmTlsEcdheProfileLeave();

    PalmTlsEcdheProfileEnter(palmTlsEcdheMap);
    if (FeIsZero(&work.point.z)) {
        err = ECC_INF_E;
    }
    else {
        FeInverse(&work.inverse, &work.point.z);
        FeSquare(&work.inverse, &work.inverse);
        FeMultiply(&work.inverse, &work.inverse, &kOne);
        FeMultiply(&work.point.x, &work.point.x, &work.inverse);
        for (unsigned i = 0; i < FIELD_LIMBS; ++i) {
            u16 digit = work.point.x.v[FIELD_LIMBS - 1 - i];
            out[2 * i] = (byte)(digit >> 8);
            out[2 * i + 1] = (byte)digit;
        }
    }
    ClearSecret(&work, sizeof(work));
    PalmTlsEcdheProfileLeave();
    return err;
}

enum {
    VERIFY_PARTS = 4, PART_LIMBS = FIELD_LIMBS / VERIFY_PARTS, PART_BITS = PART_LIMBS * 16,
    VERIFY_ODDS = 4, VERIFY_POINTS = VERIFY_ODDS * VERIFY_PARTS
};
typedef struct {
    /* Four shifted bases, then the same bases times 3, 5 and 7. */
    Affine256 points[VERIFY_POINTS];
} VerifyTable;

/* TLS verifies signatures from both the issuer and the server. Keep their
 * public multiples across full handshakes while the engine is loaded. The
 * first affine point identifies each key; a zero-initialized slot cannot
 * match a validated curve point. */
static VerifyTable gVerifyTables[2];
static u16 gRecentVerifyTable;

/* Generate 3P, 5P and 7P with one doubling and three equal-Z sums.
 * After each sum retain 2P at the new Z for the next iteration. None
 * of P, 3P or 5P can equal +/-2P in this prime-order group. Keep the
 * rescaled 2P for the chain leading to the next shifted base. */
static void BuildOddMultiples(Point256 *point, VerifyTable *out, Fe256 *z, unsigned part)
{
    Affine256 original;
    PointDoubleWith(point, FeMultiplyPublic, FeSquarePublic, true, &original);
    const Fe256 *sharedZ = &point->z;
    const Affine256 *previous = &original;
    for (unsigned i = part + VERIFY_PARTS; i < VERIFY_POINTS; i += VERIFY_PARTS) {
        Affine256 *sum = &out->points[i];
        Fe256 h, r, h2, w;
        FeSubtractPublic(&h, &previous->x, &point->x);
        FeSubtractPublic(&r, &previous->y, &point->y);
        FeSquarePublic(&h2, &h);
        /* Rescale 2P by h while computing the new odd multiple. */
        FeMultiplyPublic(&point->x, &point->x, &h2);
        FeMultiplyPublic(&w, &previous->x, &h2);
        FeSquarePublic(&sum->x, &r);
        FeSubtractPublic(&sum->x, &sum->x, &point->x);
        FeSubtractPublic(&sum->x, &sum->x, &w);
        FeSubtractPublic(&w, &w, &point->x);         /* h^3 */
        FeMultiplyPublic(&point->y, &point->y, &w);
        FeSubtractPublic(&w, &point->x, &sum->x);
        FeMultiplyPublic(&sum->y, &r, &w);
        FeSubtractPublic(&sum->y, &sum->y, &point->y);
        FeMultiplyPublic(&z[i - 1], sharedZ, &h);
        sharedZ = &z[i - 1];
        previous = sum;
    }
    point->z = *sharedZ;
}

/* The first base is already affine. Normalize the three shifted bases
 * and the twelve additional odd multiples with one batch inversion.
 * Keep this workspace off the stack on a cache hit. */
static __attribute__((noinline)) int BuildVerifyTable(VerifyTable *out)
{
    enum { COUNT = VERIFY_POINTS - 1 };
    Fe256 z[COUNT];
    {
        Point256 point = {out->points[0].x, out->points[0].y, kMontgomeryOne};
        /* Store X and Y directly in their final slots. z[i] and products[i]
         * correspond to points[i+1], since the first base is already affine. */
        for (unsigned i = 0; i < VERIFY_PARTS; ++i) {
            BuildOddMultiples(&point, out, z, i);
            if (i + 1 < VERIFY_PARTS) {
                for (unsigned bit = 1; bit < PART_BITS; ++bit)
                    PointDoublePublic(&point);
                out->points[i + 1] = (Affine256){point.x, point.y};
                z[i] = point.z;
            }
        }
    }
    Fe256 products[COUNT], reciprocal;
    products[0] = z[0];
    for (unsigned i = 1; i < COUNT; ++i)
        FeMultiplyPublic(&products[i], &products[i - 1], &z[i]);
    int err = FeInversePublic(&reciprocal, &products[COUNT - 1]);
    if (err != MP_OKAY)
        return err;
    for (unsigned i = COUNT; i-- > 0;) {
        Affine256 *entry = &out->points[i + 1];
        NormalizePublicXY(&entry->x, &entry->y, &z[i], &reciprocal,
            i ? &products[i - 1] : NULL);
    }
    return MP_OKAY;
}

/* Width-four signed digits are +/-1, +/-3, +/-5 or +/-7. Give each
 * 64-bit part its own carry digit, independent of the next part. */
static void RecodePublicPart(const u16 *words, signed char digits[PART_BITS + 1])
{
    unsigned carry = 0;
    memset(digits, 0, PART_BITS + 1);
    for (unsigned bit = 0; bit <= PART_BITS;) {
        unsigned limb = bit / 16, shift = bit % 16;
        u32 chunk = limb < PART_LIMBS ? words[limb] : 0;
        if (limb + 1 < PART_LIMBS && shift > 12)
            chunk |= (u32)words[limb + 1] << 16;
        unsigned word = ((chunk >> shift) & 15U) + carry;
        if (word & 1U) {
            carry = word >= 8;
            digits[bit] = (signed char)((int)word - (int)(16U * carry));
            bit += 4;
        }
        else {
            ++bit;
        }
    }
}

static void AddPublicDigit(Point256 *point, Affine256 digitPoint, int digit)
{
    /* A finite P-256 point has nonzero Y, so p-Y is already canonical. */
    if (digit < 0)
        PalmSubtractWords16(digitPoint.y.v, kPrime.v, digitPoint.y.v);
    if (FeIsZero(&point->z)) {
        *point = (Point256){digitPoint.x, digitPoint.y, kMontgomeryOne};
    }
    else {
        PointMixedSumPublic(point, point, &digitPoint);
    }
}

/* X/Z^2 mod n equals r when X matches one of r*Z^2 or (r+n)*Z^2
 * modulo p. The second candidate must be below p before multiplying. */
static int MatchPublicSignature(const Point256 *point, mp_int *r,
    mp_int *order, mp_int *scratch, int *verified)
{
    Fe256 z2, x, expected, difference;
    if (FeIsZero(&point->z))
        return MP_OKAY;

    FeSquarePublic(&z2, &point->z);
    FeMultiplyPublic(&x, &point->x, &kOne);
    LoadInteger(&expected, r);
    FeMultiplyPublic(&expected, &expected, &z2);
    FeSubtract(&difference, &x, &expected);
    if (FeIsZero(&difference)) {
        *verified = 1;
        return MP_OKAY;
    }

    int err = mp_add(r, order, scratch);
    if (err == MP_OKAY && IsCanonical(scratch, kPrime.v)) {
        LoadInteger(&expected, scratch);
        FeMultiplyPublic(&expected, &expected, &z2);
        FeSubtract(&difference, &x, &expected);
        *verified = FeIsZero(&difference);
    }
    return err;
}

/* Separate the scalar loop from table preparation so their temporary
 * arrays never need to be live in the same stack frame. */
static __attribute__((noinline)) int VerifyWithTable(const mp_int *u1,
    const VerifyTable *table, const mp_int *u2, mp_int *r, mp_int *order,
    mp_int *scratch, int *verified)
{
    signed char digits[VERIFY_PARTS][PART_BITS + 1];
    Fe256 odd;
    PalmTlsSignatureProfileEnter(palmTlsSignatureRecode);
    /* The verification scalars are public. For an even u1, reverse
     * the sign of each generator digit before combining it with u2*Q. */
    u16 negate = (u1->dp[0] & 1U) - 1U;
    if (negate)
        PalmSubtractWords16(odd.v, kOrder.v, u1->dp);
    else
        LoadInteger(&odd, u1);
    for (unsigned i = 0; i < VERIFY_PARTS; ++i)
        RecodePublicPart(u2->dp + i * PART_LIMBS, digits[i]);
    PalmTlsSignatureProfileLeave();
    Point256 point = {0};
    for (int bit = PART_BITS; bit >= 0; --bit) {
        if (!FeIsZero(&point.z)) {
            PalmTlsSignatureProfileEnter(palmTlsSignatureDouble);
            PointDoublePublic(&point);
            PalmTlsSignatureProfileLeave();
        }
        if ((unsigned)bit < P256_COMB_WINDOWS && u1->used) {
            u16 negative;
            u16 row = GeneratorCombRow(&odd, (unsigned)bit, &negative);
            PalmTlsSignatureProfileEnter(palmTlsSignatureAdd);
            AddPublicDigit(&point, kGeneratorComb[row], (negative ^ negate) ? -1 : 1);
            PalmTlsSignatureProfileLeave();
        }
        for (unsigned i = 0; i < VERIFY_PARTS; ++i) {
            int digit = digits[i][bit];
            if (digit) {
                unsigned magnitude = (unsigned)(digit < 0 ? -digit : digit);
                const Affine256 *entry = &table->points[(magnitude / 2) * VERIFY_PARTS + i];
                PalmTlsSignatureProfileEnter(palmTlsSignatureAdd);
                AddPublicDigit(&point, *entry, digit);
                PalmTlsSignatureProfileLeave();
            }
        }
    }
    PalmTlsSignatureProfileEnter(palmTlsSignatureCompare);
    int err = MatchPublicSignature(&point, r, order, scratch, verified);
    PalmTlsSignatureProfileLeave();
    return err;
}

/* Build a miss in scratch. Only successful verification may evict the
 * least recently used signer or promote a table. */
static __attribute__((noinline)) int VerifyNewPeer(u16 slot, const mp_int *u1,
    const Affine256 *base, const mp_int *u2, mp_int *r, mp_int *order,
    mp_int *scratch, int *verified)
{
    VerifyTable pending;
    pending.points[0] = *base;
    int err = BuildVerifyTable(&pending);
    PalmTlsSignatureProfileLeave();
    if (err != MP_OKAY)
        return err;
    err = VerifyWithTable(u1, &pending, u2, r, order, scratch, verified);
    if (err == MP_OKAY && *verified) {
        gVerifyTables[slot] = pending;
        gRecentVerifyTable = slot;
    }
    return err;
}

/* wolfSSL checks r/s before the public scalars are computed. The peer
 * is affine and its coordinates are validated before use. The scratch
 * integer may alias u1 because it is only used after the scalar loop. */
int PalmTlsP256Verify(const mp_int *u1, const ecc_point *peer, const mp_int *u2,
    mp_int *r, mp_int *order, mp_int *modulus, mp_int *scratch, int *verified)
{
    (void)modulus; /* wolfSSL calls this path only for the named P-256 curve. */
    Affine256 base;
    *verified = 0;
    PalmTlsSignatureProfileEnter(palmTlsSignaturePeerValidation);
    int err = LoadPeer(&base, peer);
    PalmTlsSignatureProfileLeave();
    if (err != MP_OKAY)
        return err;
    PalmTlsSignatureProfileEnter(palmTlsSignaturePeerTable);
    u16 slot = gRecentVerifyTable;
    if (memcmp(&base, &gVerifyTables[slot].points[0], sizeof(base)) != 0) {
        slot ^= 1U;
        if (memcmp(&base, &gVerifyTables[slot].points[0], sizeof(base)) != 0)
            return VerifyNewPeer(slot, u1, &base, u2, r, order, scratch, verified);
    }
    PalmTlsSignatureProfileLeave();
    err = VerifyWithTable(u1, &gVerifyTables[slot], u2, r, order, scratch, verified);
    if (err == MP_OKAY && *verified)
        gRecentVerifyTable = slot;
    return err;
}
