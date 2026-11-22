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

/* Add p & mask in place. The limbs of p, from low to high, are six
 * FFFF, six zeros, one, zero, and two FFFF. */
static void AddMaskedPrime(Fe256 *out, u16 mask)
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
        : [next] "+&a"(next), [word] "=&d"(word)
        : [mask] "d"(mask), [zero] "d"((u16)0), [one] "d"((u16)(mask & 1))
        : "cc", "memory");
#undef ADD_MASKED_LIMBS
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

/* A 68000 word multiply takes longer for each set bit of the source.
 * Multiplying its complement brings the combined set-bit count to 16. */
static inline __attribute__((always_inline)) u32 MultiplyWord(u16 left, u16 right)
{
    u32 product = left;
    u16 complement = (u16)~right;
    u32 padding = left;
    __asm__ volatile(
        "mulu.w %[right],%[product]\n\t"
        "mulu.w %[complement],%[padding]"
        : [product] "+&d"(product), [padding] "+&d"(padding)
        : [right] "d"(right), [complement] "d"(complement) : "cc");
    return product;
}

/* For radix R=2^256, p=R-2^224+2^192+2^96-1. The low word m
 * cancels against -m. Add the terms at words 6 and 12, subtract the
 * term at word 14, and return the contribution at word 16. */
static inline __attribute__((always_inline)) u16 CancelMontgomeryWord(u16 *row)
{
    u16 m = row[0];
    u16 carry = 0;
    u16 word;
    u32 tail;

    u16 *next = row + 7;
    __asm__ volatile(
        "add.w %[m],-2(%[next])\n\t"
        ".rept 5\n\t"
        "move.w (%[next]),%[word]\n\t"
        "addx.w %[carry],%[word]\n\t"
        "move.w %[word],(%[next])+\n\t"
        ".endr\n\t"
        "move.w (%[next]),%[word]\n\t"
        "addx.w %[m],%[word]\n\t"
        "move.w %[word],(%[next])+\n\t"
        "move.w (%[next]),%[word]\n\t"
        "addx.w %[carry],%[word]\n\t"
        "move.w %[word],(%[next])\n\t"
        "addx.w %[carry],%[carry]"
        : [next] "+&a"(next), [carry] "+&d"(carry), [word] "=&d"(word)
        : [m] "d"(m) : "cc", "memory");

    /* A carry from the positive terms implies m is nonzero. The last
     * two limbs fit in one long after swapping their order. */
    u32 amount = (u32)(m - carry);
    __asm__ volatile(
        "move.l 28(%[row]),%[tail]\n\t"
        "swap %[tail]\n\t"
        "sub.l %[amount],%[tail]\n\t"
        "subx.w %[zero],%[m]\n\t"
        "swap %[tail]\n\t"
        "move.l %[tail],28(%[row])"
        : [tail] "=&d"(tail), [m] "+&d"(m)
        : [row] "a"(row), [amount] "d"(amount), [zero] "d"((u16)0)
        : "cc", "memory");
    return m;
}

static void FeMontgomeryReduce(Fe256 *out, u16 *product)
{
    for (unsigned row = 0; row < FIELD_LIMBS; ++row) {
        u16 carry = CancelMontgomeryWord(product + row);
        u16 *next = product + row + FIELD_LIMBS;
        u16 count = FIELD_LIMBS - row - 1;
        u16 word;
        /* Propagate through the entire public suffix. MOVE and DBRA
         * preserve X between words of the addition. */
        __asm__ volatile(
            "add.w %[carry],(%[next])+\n\t"
            "1: move.w (%[next]),%[word]\n\t"
            "addx.w %[zero],%[word]\n\t"
            "move.w %[word],(%[next])+\n\t"
            "dbra %[count],1b"
            : [next] "+&a"(next), [count] "+&d"(count), [word] "=&d"(word)
            : [carry] "d"(carry), [zero] "d"((u16)0) : "cc", "memory");
    }
    FeReduce(out, product + FIELD_LIMBS, product[2 * FIELD_LIMBS]);
}

static void FeMultiply(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 product[2 * FIELD_LIMBS + 1] = {0};
    for (unsigned i = 0; i < FIELD_LIMBS; ++i) {
        u32 carry = 0;
        for (unsigned j = 0; j < FIELD_LIMBS; ++j) {
            u32 word = MultiplyWord(left->v[i], right->v[j]) + product[i+j] + carry;
            product[i+j] = (u16)word;
            carry = word >> 16;
        }
        product[i + FIELD_LIMBS] = (u16)carry;
    }
    FeMontgomeryReduce(out, product);
}

/* Off-diagonal terms occur twice in the square. Accumulate each once
 * using the low 32 bits and an extend word, then add the diagonal. */
static void FeSquare(Fe256 *out, const Fe256 *value)
{
    u16 product[2 * FIELD_LIMBS + 1];
    u32 low = 0;
    u16 high = 0;
    for (unsigned column = 0; column < 2 * FIELD_LIMBS - 1; ++column) {
        unsigned first = column < FIELD_LIMBS ? 0 : column - (FIELD_LIMBS - 1);
        for (unsigned i = first; i < column - i; ++i) {
            u32 word = MultiplyWord(value->v[i], value->v[column - i]);
            __asm__(
                "add.l %[word],%[low]\n\t"
                "addx.w %[zero],%[high]\n\t"
                "add.l %[word],%[low]\n\t"
                "addx.w %[zero],%[high]"
                : [low] "+&d"(low), [high] "+&d"(high)
                : [word] "d"(word), [zero] "d"((u16)0) : "cc");
        }
        if ((column & 1U) == 0) {
            u16 limb = value->v[column / 2];
            u32 word = MultiplyWord(limb, limb);
            __asm__("add.l %[word],%[low]\n\taddx.w %[zero],%[high]"
                : [low] "+&d"(low), [high] "+&d"(high)
                : [word] "d"(word), [zero] "d"((u16)0) : "cc");
        }
        product[column] = (u16)low;
        low = (low >> 16) | ((u32)high << 16);
        high = 0;
    }
    product[2 * FIELD_LIMBS - 1] = (u16)low;
    product[2 * FIELD_LIMBS] = 0;
    FeMontgomeryReduce(out, product);
}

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
    PalmSubtractWords16(value->v, value->v, kPrime.v);
}

static void FeAddPublic(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 carry = PalmAddWords16(out->v, left->v, right->v);
    FeReducePublic(out, carry);
}

static void FeSubtractPublic(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    if (PalmSubtractWords16(out->v, left->v, right->v))
        PalmAddWords16(out->v, out->v, kPrime.v);
}

/* Shift a public value right by one, bringing in the low bit of high. */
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

static void FeHalfPublic(Fe256 *out, const Fe256 *x)
{
    u16 carry = 0;
    if (x->v[0] & 1U)
        carry = PalmAddWords16(out->v, x->v, kPrime.v);
    else if (out != x)
        *out = *x;
    FeShiftRight(out, carry);
}

static void FeThreeHalvesPublic(Fe256 *out, const Fe256 *x)
{
    Fe256 half;
    FeHalfPublic(&half, x);
    FeAddPublic(out, x, &half);
}

/* Cancel two 16-bit limbs per round with the 68000's long arithmetic.
 * In radix B=2^32, p=B^8-B^7+B^6+B^3-1. Adding m*p for m=row[0]
 * cancels that digit. Each round adds m at digits 3 and 6, subtracts m
 * at digit 7, and adds m at digit 8. Only public operands reach here. */
static void FeMontgomeryReducePublic(Fe256 *out, u16 *product)
{
    u16 *row = product;
    u16 *dest = out->v;
    u16 count = 7, pending = 0;
    u16 high = product[2 * FIELD_LIMBS];
    u32 m, word;
    __asm__ volatile(
        /* Pack adjacent little-endian limbs into native big-endian longs. */
        ".rept 16\n\t"
        "move.l (%[row]),%[word]\n\t"
        "swap %[word]\n\t"
        "move.l %[word],(%[row])+\n\t"
        ".endr\n\t"
        "lea -64(%[row]),%[row]\n\t"
        "1: move.l (%[row]),%[m]\n\t"
        "add.l %[m],12(%[row])\n\t"
        "bcc.s 2f\n\t"
        "addq.l #1,16(%[row])\n\t"
        "bcc.s 2f\n\t"
        "addq.l #1,20(%[row])\n\t"
        "2: move.l 24(%[row]),%[word]\n\t"
        "addx.l %[m],%[word]\n\t"
        "move.l %[word],24(%[row])\n\t"
        /* A carry out of digit 6 implies m != 0, so m-carry fits. */
        "move.l %[m],%[word]\n\t"
        "subx.l %[zero],%[word]\n\t"
        "sub.l %[word],28(%[row])\n\t"
        "subx.l %[zero],%[m]\n\t"
        /* Carry beyond digit 8 is first needed at digit 8 of the next row. */
        "lsr.w #1,%[pending]\n\t"
        "move.l 32(%[row]),%[word]\n\t"
        "addx.l %[m],%[word]\n\t"
        "move.l %[word],32(%[row])\n\t"
        "addx.w %[pending],%[pending]\n\t"
        "addq.l #4,%[row]\n\t"
        "dbra %[count],1b\n\t"
        ".rept 8\n\t"
        "move.l (%[row])+,%[word]\n\t"
        "swap %[word]\n\t"
        "move.l %[word],(%[dest])+\n\t"
        ".endr"
        : [row] "+&a"(row), [dest] "+&a"(dest), [pending] "+&d"(pending),
          [count] "+&d"(count), [m] "=&d"(m), [word] "=&d"(word)
        : [zero] "d"((u32)0) : "cc", "memory");
    FeReducePublic(out, high + pending);
}

enum { HALF_LIMBS = FIELD_LIMBS / 2, HALF_PRODUCT_LIMBS = 2 * HALF_LIMBS };
_Static_assert(HALF_LIMBS == 8, "public Comba kernels use eight-word halves");

#define HALF_ADD_PRODUCT \
    "move.w (2*.Lword%=)(%[left]),%[term]\n\t" \
    "mulu.w (2*(.Lcolumn%= - .Lword%=))(%[right]),%[term]\n\t" \
    PALM_COMBA_8_ACCUMULATE

static void MultiplyHalf(u16 *out, const u16 *left, const u16 *right)
{
    u32 low = 0, term;
    u16 high;
    __asm__ volatile(PALM_COMBA_8_MULTIPLY(HALF_ADD_PRODUCT)
        : [out] "+&a"(out), [low] "+&d"(low), [high] "=&d"(high), [term] "=&d"(term)
        : [left] "a"(left), [right] "a"(right), [zero] "d"((u16)0) : "cc", "memory");
}

static void SquareHalf(u16 *out, const u16 *value)
{
    u32 low, carry = 0, term;
    u16 high;
    __asm__ volatile(PALM_COMBA_8_SQUARE(HALF_ADD_PRODUCT)
        : [out] "+&a"(out), [carry] "+&d"(carry), [low] "=&d"(low),
          [high] "=&d"(high), [term] "=&d"(term)
        : [left] "a"(value), [right] "a"(value), [zero] "d"((u16)0) : "cc", "memory");
}

#undef HALF_ADD_PRODUCT

/* Return the sign of low - high and write its magnitude. The caller
 * only supplies public coordinates or verification intermediates. */
static bool HalfDifference(u16 *out, const Fe256 *value)
{
    const u16 *low = value->v;
    const u16 *high = low + HALF_LIMBS;
    u16 *next = out;
    u16 word, rhs;
    __asm__ volatile(
        "move.w (%[low])+,%[word]\n\t"
        "sub.w (%[high])+,%[word]\n\t"
        "move.w %[word],(%[next])+\n\t"
        ".rept 7\n\t"
        "move.w (%[low])+,%[word]\n\t"
        "move.w (%[high])+,%[rhs]\n\t"
        "subx.w %[rhs],%[word]\n\t"
        "move.w %[word],(%[next])+\n\t"
        ".endr\n\t"
        "subx.w %[word],%[word]"
        : [next] "+&a"(next), [low] "+&a"(low), [high] "+&a"(high),
          [word] "=&d"(word), [rhs] "=&d"(rhs) : : "cc", "memory");
    if (word) {
        __asm__ volatile(
            "neg.w (%[out])+\n\t"
            ".rept 7\n\t"
            "negx.w (%[out])+\n\t"
            ".endr"
            : [out] "+a"(out) : : "cc", "memory");
    }
    return word != 0;
}

/* Reassemble the exact 512-bit product. With B = 2^128, the coefficient of
 * B is lowProduct + highProduct - (aLow - aHigh)*(bLow - bHigh).
 * Its magnitude can occupy 257 bits, so keep the extra carry word. */
static void CombineHalfProducts(u16 *product, u16 *middle, bool subtract)
{
    /* The first subtraction can borrow. Its mask represents -1 in the
     * high word. Adding the high product gives the unsigned cross term. */
    u16 high;
    if (subtract)
        high = PalmSubtractWords16(middle, product, middle);
    else
        high = PalmAddWords16(middle, product, middle) & 1U;
    high += PalmAddWords16(middle, middle, product + HALF_PRODUCT_LIMBS) & 1U;

    u16 *dest = product + HALF_LIMBS;
    high += PalmAddWords16(dest, dest, middle) & 1U;
    dest += HALF_PRODUCT_LIMBS;
    while (high) {
        u32 word = (u32)*dest + high;
        *dest++ = (u16)word;
        high = (u16)(word >> 16);
    }
}

static void FeMultiplyPublic(Fe256 *out, const Fe256 *left, const Fe256 *right)
{
    u16 product[2 * FIELD_LIMBS + 1], middle[HALF_PRODUCT_LIMBS];
    u16 leftDiff[HALF_LIMBS], rightDiff[HALF_LIMBS];
    bool leftNegative = HalfDifference(leftDiff, left);
    bool rightNegative = HalfDifference(rightDiff, right);
    MultiplyHalf(product, left->v, right->v);
    MultiplyHalf(product + HALF_PRODUCT_LIMBS, left->v + HALF_LIMBS, right->v + HALF_LIMBS);
    MultiplyHalf(middle, leftDiff, rightDiff);
    product[2 * FIELD_LIMBS] = 0;
    CombineHalfProducts(product, middle, leftNegative == rightNegative);
    FeMontgomeryReducePublic(out, product);
}

static void FeSquarePublic(Fe256 *out, const Fe256 *value)
{
    u16 product[2 * FIELD_LIMBS + 1], middle[HALF_PRODUCT_LIMBS];
    u16 difference[HALF_LIMBS];
    HalfDifference(difference, value);
    SquareHalf(product, value->v);
    SquareHalf(product + HALF_PRODUCT_LIMBS, value->v + HALF_LIMBS);
    SquareHalf(middle, difference);
    product[2 * FIELD_LIMBS] = 0;
    CombineHalfProducts(product, middle, true);
    FeMontgomeryReducePublic(out, product);
}

#include "p256_inverse.inc"

/* Compile separate point operations for private and public operands. */
typedef void (*FieldBinary)(Fe256 *, const Fe256 *, const Fe256 *);
typedef void (*FieldSquare)(Fe256 *, const Fe256 *);

/* Double in Jacobian coordinates for a=-3. The output can alias the input. */
static inline __attribute__((always_inline)) void PointDoubleWith(Point256 *point,
    FieldBinary multiply, FieldSquare square, bool publicInputs)
{
    Fe256 delta, gamma, beta, alpha, temporary;
    FieldBinary add = publicInputs ? FeAddPublic : FeAdd;
    FieldBinary subtract = publicInputs ? FeSubtractPublic : FeSubtract;
    square(&delta, &point->z);
    square(&gamma, &point->y);
    multiply(&beta, &point->x, &gamma);
    subtract(&temporary, &point->x, &delta);
    add(&delta, &point->x, &delta);
    multiply(&temporary, &temporary, &delta);
    multiply(&point->z, &point->y, &point->z);
    if (publicInputs) {
        /* Use Z'=YZ, half the usual Jacobian Z. X' is scaled by 1/4
         * and Y' by 1/8, giving alpha=3*(X^2-Z^4)/2 and beta=X*Y^2. */
        FeThreeHalvesPublic(&alpha, &temporary);
    }
    else {
        add(&alpha, &temporary, &temporary);
        add(&alpha, &alpha, &temporary);
        add(&point->z, &point->z, &point->z);
        add(&beta, &beta, &beta);
        add(&beta, &beta, &beta);
    }
    square(&point->x, &alpha);
    subtract(&point->x, &point->x, &beta);
    subtract(&point->x, &point->x, &beta);
    subtract(&temporary, &beta, &point->x);
    multiply(&point->y, &alpha, &temporary);
    square(&temporary, &gamma);
    if (!publicInputs) {
        for (unsigned i = 0; i < 3; ++i)
            add(&temporary, &temporary, &temporary);
    }
    subtract(&point->y, &point->y, &temporary);
}

static void PointDouble(Point256 *point)
{
    PointDoubleWith(point, FeMultiply, FeSquare, false);
}

static void PointDoublePublic(Point256 *point)
{
    PointDoubleWith(point, FeMultiplyPublic, FeSquarePublic, true);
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
    multiply(&sum->z, &point->z, &h);
}

static void PointMixedSumPublic(Point256 *sum, const Point256 *point,
    const Affine256 *affine)
{
    PointMixedSumWith(sum, point, affine, FeMultiplyPublic, FeSquarePublic, true);
}

/* The processed scalar bits and the new digit occupy disjoint positions
 * in either schedule. Their sum is below the group order, so real finite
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
    PointMixedSumWith(&sum, point, affine, FeMultiply, FeSquare, false);
    FeMultiply(&x, &affine->x, &scale->z2);
    FeMultiply(&y, &affine->y, &scale->z3);
    SelectMixed(&point->x, &sum.x, &x, keep, add, start);
    SelectMixed(&point->y, &sum.y, &y, keep, add, start);
    SelectMixed(&point->z, &sum.z, &scale->z, keep, add, start);
}

static void SelectGenerator(Affine256 *selected, u16 digit)
{
    const volatile Affine256 *table = kGeneratorComb;
    memset(selected, 0, sizeof(*selected));
    digit |= IsZero(digit); /* G is the dummy operand for digit zero. */
    for (u16 row = 1; row <= P256_COMB_DIGITS; ++row) {
        u16 mask = (u16)(0U - IsZero(row ^ digit));
        for (unsigned i = 0; i < FIELD_LIMBS; ++i) {
            selected->x.v[i] |= table[row - 1].x.v[i] & mask;
            selected->y.v[i] |= table[row - 1].y.v[i] & mask;
        }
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

static u16 GeneratorCombDigit(const mp_int *scalar, unsigned window)
{
    u16 digit = 0;
    for (unsigned tooth = 0; tooth < P256_COMB_WIDTH; ++tooth) {
        unsigned bit = window + tooth * P256_COMB_WINDOWS;
        if (bit < 256)
            digit |= ((scalar->dp[bit / 16] >> (bit % 16)) & 1U) << tooth;
    }
    return digit;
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

    memset(&work.point, 0, sizeof(work.point));
    PrepareScale(&work.scale, randomizer);

    for (int window = P256_COMB_WINDOWS - 1; window >= 0; --window) {
        u16 digit = GeneratorCombDigit(scalar, (unsigned)window);
        PointDouble(&work.point);
        SelectGenerator(&work.selected, digit);
        PointAddDigit(&work.point, &work.selected, IsZero(digit) ^ 1U, &work.scale);
    }

    FeInverse(&work.inverse, &work.point.z);
    FeSquare(&work.squared, &work.inverse);
    FeMultiply(&work.cubed, &work.squared, &work.inverse);
    FeMultiply(&work.point.x, &work.point.x, &work.squared);
    FeMultiply(&work.point.y, &work.point.y, &work.cubed);
    FeMultiply(&work.point.x, &work.point.x, &kOne);
    FeMultiply(&work.point.y, &work.point.y, &kOne);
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

/* Binary extended GCD for a nonzero public Montgomery coordinate t=xR.
 * Maintain a*t = u*R^2 and b*t = v*R^2 modulo p. The common odd gcd is
 * 1, so its coefficient is R^2/t = (1/x)R, already in Montgomery form. */
static int FeInversePublic(Fe256 *out, const Fe256 *t)
{
    if (FeIsZero(t))
        return MP_VAL;
    Fe256 u = *t, v = kPrime, a = kMontgomerySquare, b = kZero;
    for (;;) {
        while (!(u.v[0] & 1U)) {
            FeShiftRight(&u, 0);
            FeHalfPublic(&a, &a);
        }
        while (!(v.v[0] & 1U)) {
            FeShiftRight(&v, 0);
            FeHalfPublic(&b, &b);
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
            FeSubtractPublic(&a, &a, &b);
        }
        else {
            PalmSubtractWords16(v.v, v.v, u.v);
            FeSubtractPublic(&b, &b, &a);
        }
    }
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
    for (unsigned i = count; i > 0; --i) {
        Point256 *entry = &data[i - 1];
        Fe256 zInverse = reciprocal;
        Fe256 power;
        if (i > 1) {
            FeMultiplyPublic(&zInverse, &reciprocal, &products[i - 2]);
            FeMultiplyPublic(&reciprocal, &reciprocal, &entry->z);
        }
        FeSquarePublic(&power, &zInverse);
        FeMultiplyPublic(&entry->x, &entry->x, &power);
        FeMultiplyPublic(&power, &power, &zInverse);
        FeMultiplyPublic(&entry->y, &entry->y, &power);
        entry->z = kMontgomeryOne;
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

static void SelectPeer(Affine256 *selected, const volatile Point256 *table,
    u16 digit)
{
    memset(selected, 0, sizeof(*selected));
    digit |= IsZero(digit);
    for (u16 row = 1; row <= WINDOW_POINTS; ++row) {
        u16 mask = (u16)(0U - IsZero(row ^ digit));
        for (unsigned i = 0; i < FIELD_LIMBS; ++i) {
            selected->x.v[i] |= table[row - 1].x.v[i] & mask;
            selected->y.v[i] |= table[row - 1].y.v[i] & mask;
        }
    }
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
        SelectPeer(&work.selected, table, digit);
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

enum { VERIFY_PARTS = 4, PART_LIMBS = FIELD_LIMBS / VERIFY_PARTS, PART_BITS = PART_LIMBS * 16 };
typedef struct {
    Affine256 base[VERIFY_PARTS];
    Affine256 triple[VERIFY_PARTS];
} VerifyTable;

/* One public table per loaded synchronous 68K engine. Its first affine
 * entry identifies the exact validated key. The initial all-zero entry is
 * not a curve point. Publish a replacement only after a valid signature. */
static VerifyTable gVerifyTable;

/* Split Q into bases Q, [2^64]Q, [2^128]Q and [2^192]Q. Keep the running
 * doublings projective, then normalize all the shifted bases together.
 * Width-3 signed digits use just the base and its triple. */
static int BuildVerifyTable(VerifyTable *out, const Affine256 *peer)
{
    Point256 points[VERIFY_PARTS];
    Fe256 products[VERIFY_PARTS];
    points[0] = (Point256){peer->x, peer->y, kMontgomeryOne};
    for (unsigned i = 1; i < VERIFY_PARTS; ++i) {
        points[i] = points[i - 1];
        for (unsigned bit = 0; bit < PART_BITS; ++bit)
            PointDoublePublic(&points[i]);
    }
    int err = NormalizePublicPoints(points + 1, VERIFY_PARTS - 1, products);
    if (err != MP_OKAY)
        return err;
    for (unsigned i = 0; i < VERIFY_PARTS; ++i) {
        out->base[i] = (Affine256){points[i].x, points[i].y};
        PointDoublePublic(&points[i]);
        PointMixedSumPublic(&points[i], &points[i], &out->base[i]);
    }
    err = NormalizePublicPoints(points, VERIFY_PARTS, products);
    if (err == MP_OKAY) {
        for (unsigned i = 0; i < VERIFY_PARTS; ++i)
            out->triple[i] = (Affine256){points[i].x, points[i].y};
    }
    return err;
}

/* Recode exactly one 64-bit part. Its top carry has its own digit and
 * must not consume a bit from the next part. */
static void RecodePublicPart(const u16 *words, signed char digits[PART_BITS + 1])
{
    unsigned carry = 0;
    memset(digits, 0, PART_BITS + 1);
    for (unsigned bit = 0; bit <= PART_BITS;) {
        unsigned limb = bit / 16, shift = bit % 16;
        u32 chunk = limb < PART_LIMBS ? words[limb] : 0;
        if (limb + 1 < PART_LIMBS && shift > 13)
            chunk |= (u32)words[limb + 1] << 16;
        unsigned word = ((chunk >> shift) & 7U) + carry;
        if (word & 1U) {
            carry = word >= 4;
            digits[bit] = (signed char)((int)word - (int)(8U * carry));
            bit += 3;
        }
        else {
            ++bit;
        }
    }
}

static void AddPublicDigit(Point256 *point, Affine256 digitPoint, int digit)
{
    if (digit < 0)
        FeSubtract(&digitPoint.y, &kZero, &digitPoint.y);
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

/* wolfSSL checks r/s and computes both public scalars modulo the group order.
 * The peer is affine and its coordinates are validated before use. */
int PalmTlsP256Verify(const mp_int *u1, const ecc_point *peer, const mp_int *u2,
    mp_int *r, mp_int *order, mp_int *modulus, mp_int *scratch, int *verified)
{
    (void)modulus; /* wolfSSL calls this path only for the named P-256 curve. */
    signed char digits[VERIFY_PARTS][PART_BITS + 1];
    VerifyTable table;
    Point256 point = {0};
    Affine256 affine;
    *verified = 0;
    PalmTlsSignatureProfileEnter(palmTlsSignaturePeerValidation);
    int err = LoadPeer(&affine, peer);
    PalmTlsSignatureProfileLeave();
    if (err != MP_OKAY)
        return err;
    PalmTlsSignatureProfileEnter(palmTlsSignaturePeerTable);
    bool cached = memcmp(&affine, &gVerifyTable.base[0], sizeof(affine)) == 0;
    if (cached)
        table = gVerifyTable;
    else
        err = BuildVerifyTable(&table, &affine);
    PalmTlsSignatureProfileLeave();
    if (err != MP_OKAY)
        return err;

    PalmTlsSignatureProfileEnter(palmTlsSignatureRecode);
    for (unsigned i = 0; i < VERIFY_PARTS; ++i)
        RecodePublicPart(u2->dp + i * PART_LIMBS, digits[i]);
    PalmTlsSignatureProfileLeave();
    for (int bit = PART_BITS; bit >= 0; --bit) {
        if (!FeIsZero(&point.z)) {
            PalmTlsSignatureProfileEnter(palmTlsSignatureDouble);
            PointDoublePublic(&point);
            PalmTlsSignatureProfileLeave();
        }
        if ((unsigned)bit < P256_COMB_WINDOWS) {
            u16 digit = GeneratorCombDigit(u1, (unsigned)bit);
            if (digit) {
                PalmTlsSignatureProfileEnter(palmTlsSignatureAdd);
                AddPublicDigit(&point, kGeneratorComb[digit - 1], 1);
                PalmTlsSignatureProfileLeave();
            }
        }
        for (unsigned i = 0; i < VERIFY_PARTS; ++i) {
            int digit = digits[i][bit];
            if (digit) {
                const Affine256 *entry = digit == 1 || digit == -1
                    ? &table.base[i] : &table.triple[i];
                PalmTlsSignatureProfileEnter(palmTlsSignatureAdd);
                AddPublicDigit(&point, *entry, digit);
                PalmTlsSignatureProfileLeave();
            }
        }
    }
    PalmTlsSignatureProfileEnter(palmTlsSignatureCompare);
    err = MatchPublicSignature(&point, r, order, scratch, verified);
    PalmTlsSignatureProfileLeave();
    if (!cached && err == MP_OKAY && *verified)
        gVerifyTable = table;
    return err;
}
