/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "tls_x25519_68k.h"
#include <string.h>

#ifdef __m68k__
#include "palm_comba_68k.h"
#include "palm_word_chain_68k.h"
#endif

#ifdef PALM_WOLFSSL_68K_X25519
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/random.h>
#include "tls_handshake_profile.h"
#endif

typedef uint16_t u16;
typedef uint32_t u32;

enum { LIMBS = 16, HALF_LIMBS = LIMBS / 2 };
_Static_assert(LIMBS == 16, "68K field kernels use sixteen-word rows and eight-word halves");
typedef struct { u16 limb[LIMBS]; } Field;
typedef struct { Field plus, minus, xy2d; } AffineNiels;
typedef struct { Field x, y, z, t; } EdwardsPoint;

#include "x25519_comb.inc"

static const Field kPrime = {{
    0xffed, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x7fff
}};

static inline __attribute__((always_inline)) u16 WordMask(u16 bit)
{
    u16 mask = (u16)(0U - bit);
#ifdef __m68k__
    /* Keep GCC from turning a masked assignment into a branch. */
    __asm__("" : "+d"(mask));
#endif
    return mask;
}

#ifdef __m68k__
/* Limbs are least-significant first, but each 68000 longword loads the
 * lower limb into its high half. SWAP puts each pair in arithmetic order.
 * MOVEM and SWAP preserve X across both four-register groups. */
#define ADJUST_FIELD_WORDS(op) \
    ".set .Lpair%=,0\n\t" \
    ".irp offset,0,16\n\t" \
    "movem.l \\offset(%[out]),%%d0-%%d3\n\t" \
    ".irp reg,d0,d1,d2,d3\n\t" \
    "swap %%\\reg\n\t" \
    ".if .Lpair%= == 0\n\t" \
    op ".l %[adjust],%%\\reg\n\t" \
    ".else\n\t" \
    op "x.l %[zero],%%\\reg\n\t" \
    ".endif\n\t" \
    "swap %%\\reg\n\t" \
    ".set .Lpair%=,.Lpair%=+1\n\t" \
    ".endr\n\t" \
    "movem.l %%d0-%%d3,\\offset(%[out])\n\t" \
    ".endr\n\t" \
    "subx.w %[final],%[final]"
#endif

/* Internal elements occupy 256 bits, with 2^256 = 38 (mod p). */
static u16 AddWord(Field *out, u32 carry)
{
#ifdef __m68k__
    u16 final;
    __asm__ volatile(ADJUST_FIELD_WORDS("add")
        : [final] "=&d"(final)
        : [out] "a"(out->limb), [adjust] "d"(carry), [zero] "d"((u32)0)
        : "d0", "d1", "d2", "d3", "cc", "memory");
    return final & 1U;
#else
    for (unsigned i = 0; i < LIMBS; i++) {
        carry += out->limb[i];
        out->limb[i] = (u16)carry;
        carry >>= 16;
    }
    return (u16)carry;
#endif
}

#ifdef __m68k__
/* Keep the full-width adjustment independently callable by the linked
 * instruction tests even when the comb is its only remaining caller. */
__attribute__((noipa))
#endif
static u16 SubtractWord(Field *out, u16 borrow)
{
#ifdef __m68k__
    u16 final;
    __asm__ volatile(ADJUST_FIELD_WORDS("sub")
        : [final] "=&d"(final)
        : [out] "a"(out->limb), [adjust] "d"((u32)borrow), [zero] "d"((u32)0)
        : "d0", "d1", "d2", "d3", "cc", "memory");
    return final & 1U;
#else
    for (unsigned i = 0; i < LIMBS; i++) {
        u32 word = (u32)out->limb[i] - borrow;
        out->limb[i] = (u16)word;
        borrow = (u16)(word >> 31);
    }
    return borrow;
#endif
}

#ifdef __m68k__
/* PalmAddWords16 and PalmSubtractWords16 already return masks. Apply
 * 38 directly, keeping the final mask from the adjustment in a register.
 * If the correction itself wraps, the low limb is below 38 for addition
 * or at least 2^16-38 for subtraction. One more word always suffices. */
#define FOLD_MASK(op, mask) \
    do { \
        u16 final; \
        __asm__ volatile(ADJUST_FIELD_WORDS(op) "\n\t" \
            "and.w #38,%[final]\n\t" \
            op ".w %[final],(%[out])" \
            : [final] "=&d"(final) \
            : [out] "a"(out->limb), [adjust] "d"((u32)((mask) & 38U)), [zero] "d"((u32)0) \
            : "d0", "d1", "d2", "d3", "cc", "memory"); \
    } while (0)
#else
static void FoldCarry(Field *out, u16 carry)
{
    /* carry <= 38. If adding 38*carry wraps, the residue is below 1444,
     * so the second correction fits entirely in limb zero. */
    carry = AddWord(out, 38U * carry);
    out->limb[0] += 38U * carry;
}
#endif

static void FieldAdd(Field *out, const Field *left, const Field *right)
{
#ifdef __m68k__
    u16 carry = PalmAddWords16(out->limb, left->limb, right->limb);
    FOLD_MASK("add", carry);
#else
    u32 carry = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        u32 word = (u32)left->limb[i] + right->limb[i] + carry;
        out->limb[i] = (u16)word;
        carry = word >> 16;
    }
    FoldCarry(out, (u16)carry);
#endif
}

static void FieldSubtract(Field *out, const Field *left, const Field *right)
{
#ifdef __m68k__
    u16 borrow = PalmSubtractWords16(out->limb, left->limb, right->limb);
    FOLD_MASK("sub", borrow);
#else
    u32 borrow = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        u32 word = (u32)left->limb[i] - right->limb[i] - borrow;
        out->limb[i] = (u16)word;
        borrow = word >> 31;
    }
    borrow = SubtractWord(out, 38U * borrow);
    /* On underflow the low limb is at least 2^16 - 38. */
    out->limb[0] -= 38U * borrow;
#endif
}

#undef FOLD_MASK
#undef ADJUST_FIELD_WORDS

static void ReduceProduct(Field *out, const u16 product[2 * LIMBS])
{
#ifdef __m68k__
    /* The native kernels write exact products most significant word first.
     * Fold 38*high + low. Process the top column first and fold its bits
     * above bit 254 into the low column using 2^255 = 19. This leaves
     * at most 32767 in the top limb, so the incoming carry (at most 39)
     * fits without a second pass over the field. */
    const u16 *low = product + 2 * LIMBS, *high = product + LIMBS;
    u16 *dest = out->limb;
    u32 top, carry, term;
    /* The top sum is at most 39*65535. Doubling it clears X and puts
     * the quotient (at most 77) in the upper word. Its fold is at most
     * 1463, so the next carry is bounded by (39*65535+1463) >> 16.
     * SWAP, MULU and MOVE preserve X for each following column. */
    __asm__ volatile(
        "move.w -32(%[high]),%[top]\n\t"
        "mulu.w %[factor],%[top]\n\t"
        "moveq #0,%[carry]\n\t"
        "move.w (%[high]),%[carry]\n\t"
        "add.l %[top],%[carry]\n\t"
        "move.w %[carry],%[top]\n\t"
        "and.w #0x7fff,%[top]\n\t"
        "add.l %[carry],%[carry]\n\t"
        "swap %[carry]\n\t"
        "mulu.w %[fold],%[carry]\n\t"
        ".rept 15\n\t"
        "move.w -(%[high]),%[term]\n\t"
        "mulu.w %[factor],%[term]\n\t"
        "addx.l %[term],%[carry]\n\t"
        "add.w -(%[low]),%[carry]\n\t"
        "move.w %[carry],(%[dest])+\n\t"
        "move.w %[zero],%[carry]\n\t"
        "swap %[carry]\n\t"
        ".endr\n\t"
        "addx.w %[top],%[carry]\n\t"
        "move.w %[carry],(%[dest])"
        : [dest] "+&a"(dest), [high] "+&a"(high), [low] "+&a"(low),
          [carry] "=&d"(carry), [term] "=&d"(term), [top] "=&d"(top)
        : [factor] "d"((u16)38), [zero] "d"((u16)0), [fold] "d"((u16)19)
        : "cc", "memory");
#else
    u32 carry = 0;
    for (unsigned i = 0; i < LIMBS; ++i) {
        carry += (u32)product[i + LIMBS] * 38 + product[i];
        out->limb[i] = (u16)carry;
        carry >>= 16;
    }
    FoldCarry(out, carry);
#endif
}

#ifdef __m68k__
static void FieldMultiply(Field *out, const Field *left, const Field *right)
{
    u16 product[2 * LIMBS];
    PalmMultiplyPrivate256(product, left->limb, right->limb);
    ReduceProduct(out, product);
}

static void FieldMultiplyByPublic(Field *out, const Field *left, const Field *peer)
{
    u16 product[2 * LIMBS];
    PalmMultiplyByPublic256(product, left->limb, peer->limb);
    ReduceProduct(out, product);
}

static void FieldSquare(Field *out, const Field *value)
{
    u16 product[2 * LIMBS];
    PalmSquarePrivate256(product, value->limb);
    ReduceProduct(out, product);
}

#else
static void MultiplyHalf(u16 *out, const u16 *left, const u16 *right)
{
    memset(out, 0, LIMBS * sizeof(*out));
    for (unsigned i = 0; i < HALF_LIMBS; i++) {
        u32 carry = 0;
        for (unsigned j = 0; j < HALF_LIMBS; j++) {
            u32 word = (u32)left[i] * right[j] + out[i + j] + carry;
            out[i + j] = (u16)word;
            carry = word >> 16;
        }
        out[i + HALF_LIMBS] = (u16)carry;
    }
}

static void SquareHalf(u16 *out, const u16 *value)
{
    MultiplyHalf(out, value, value);
}

/* Store |low - high| and return the borrow. Taking the magnitude always
 * visits all eight words, even when the halves are equal. */
static u16 HalfDifference(u16 *out, const Field *value)
{
    u32 borrow = 0;
    for (unsigned i = 0; i < HALF_LIMBS; i++) {
        u32 word = (u32)value->limb[i] - value->limb[i + HALF_LIMBS] - borrow;
        out[i] = (u16)word;
        borrow = word >> 31;
    }
    u16 mask = WordMask((u16)borrow);
    u32 carry = borrow;
    for (unsigned i = 0; i < HALF_LIMBS; i++) {
        carry += out[i] ^ mask;
        out[i] = (u16)carry;
        carry >>= 16;
    }
    return (u16)borrow;
}

/* The middle coefficient is lowProduct + highProduct minus the signed
 * difference product. It can take 257 bits. Add it at bit 128 and carry
 * through the rest of the product on a fixed schedule. */
static void CombineHalfProducts(u16 product[2 * LIMBS], u16 middle[LIMBS + 1], u16 subtract)
{
    u16 mask = WordMask(subtract);
    int32_t carry = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        int32_t term = (int32_t)(middle[i] ^ mask) - mask;
        int32_t word = (int32_t)product[i] + product[i + LIMBS] + term + carry;
        middle[i] = (u16)word;
        carry = word >> 16;
    }
    middle[LIMBS] = (u16)carry;

    u32 carryWord = 0;
    u16 *dest = product + HALF_LIMBS;
    for (unsigned i = 0; i <= LIMBS; i++) {
        carryWord += (u32)dest[i] + middle[i];
        dest[i] = (u16)carryWord;
        carryWord >>= 16;
    }
    for (unsigned i = LIMBS + 1; i < 2 * LIMBS - HALF_LIMBS; i++) {
        carryWord += dest[i];
        dest[i] = (u16)carryWord;
        carryWord >>= 16;
    }
}

static void FieldMultiply(Field *out, const Field *left, const Field *right)
{
    u16 product[2 * LIMBS], middle[LIMBS + 1];
    u16 leftDiff[HALF_LIMBS], rightDiff[HALF_LIMBS];
    u16 leftBorrow = HalfDifference(leftDiff, left);
    u16 rightBorrow = HalfDifference(rightDiff, right);
    MultiplyHalf(product, left->limb, right->limb);
    MultiplyHalf(product + LIMBS, left->limb + HALF_LIMBS, right->limb + HALF_LIMBS);
    MultiplyHalf(middle, leftDiff, rightDiff);
    CombineHalfProducts(product, middle, (u16)(1U ^ leftBorrow ^ rightBorrow));
    ReduceProduct(out, product);
}

static void FieldMultiplyByPublic(Field *out, const Field *left, const Field *peer)
{
    FieldMultiply(out, left, peer);
}

static void FieldSquare(Field *out, const Field *value)
{
    u16 product[2 * LIMBS], middle[LIMBS + 1], difference[HALF_LIMBS];
    HalfDifference(difference, value);
    SquareHalf(product, value->limb);
    SquareHalf(product + LIMBS, value->limb + HALF_LIMBS);
    SquareHalf(middle, difference);
    CombineHalfProducts(product, middle, 1);
    ReduceProduct(out, product);
}

#endif

static void SquareTimes(Field *out, const Field *in, unsigned count)
{
    FieldSquare(out, in);
    for (unsigned i = 1; i < count; i++) FieldSquare(out, out);
}

static void FieldInvert(Field *out, const Field *value)
{
    Field a, b, c, d;
    FieldSquare(&a, value);
    SquareTimes(&b, &a, 2);
    FieldMultiply(&b, &b, value);
    FieldMultiply(&a, &a, &b);         /* z^11 */
    FieldSquare(&c, &a);
    FieldMultiply(&b, &b, &c);         /* z^(2^5-1) */
    SquareTimes(&c, &b, 5);
    FieldMultiply(&b, &c, &b);         /* z^(2^10-1) */
    SquareTimes(&c, &b, 10);
    FieldMultiply(&c, &c, &b);         /* z^(2^20-1) */
    SquareTimes(&d, &c, 20);
    FieldMultiply(&c, &d, &c);
    SquareTimes(&c, &c, 10);
    FieldMultiply(&b, &c, &b);         /* z^(2^50-1) */
    SquareTimes(&c, &b, 50);
    FieldMultiply(&c, &c, &b);
    SquareTimes(&d, &c, 100);
    FieldMultiply(&c, &d, &c);
    SquareTimes(&c, &c, 50);
    FieldMultiply(&b, &c, &b);         /* z^(2^250-1) */
    SquareTimes(&b, &b, 5);
    FieldMultiply(out, &b, &a);        /* z^(2^255-21) */
}

static void DecodeField(Field *out, const uint8_t input[32])
{
    for (unsigned i = 0; i < LIMBS; i++)
        out->limb[i] = input[2 * i] | ((u16)input[2 * i + 1] << 8);
}

static void EncodeField(uint8_t output[32], Field *value)
{
    /* Two folds at bit 255 leave a value below 2^255, then subtract p once. */
    for (unsigned i = 0; i < 2; i++) {
        u16 high = value->limb[LIMBS - 1] >> 15;
        value->limb[LIMBS - 1] &= 0x7fff;
        AddWord(value, 19U * high);
    }
    Field reduced;
    u32 borrow = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        u32 word = (u32)value->limb[i] - kPrime.limb[i] - borrow;
        reduced.limb[i] = (u16)word;
        borrow = word >> 31;
    }
    u16 keep = (u16)(0U - borrow);
    for (unsigned i = 0; i < LIMBS; i++) {
        u16 word = (value->limb[i] & keep) | (reduced.limb[i] & (u16)~keep);
        output[2 * i] = (uint8_t)word;
        output[2 * i + 1] = (uint8_t)(word >> 8);
    }
}

static void ClampScalar(uint8_t output[32], const uint8_t input[32])
{
    memcpy(output, input, 32);
    output[0] &= 248;
    output[31] = (output[31] & 127) | 64;
}

static void ClearWork(void *work, unsigned size)
{
    volatile uint8_t *bytes = work;
    for (unsigned i = 0; i < size; i++) bytes[i] = 0;
}

/* RFC 8032 §5.1.4 doubling for a = -1. */
static void Double(EdwardsPoint *point)
{
    Field a, b, c, e, f, g, h;
    FieldSquare(&a, &point->x);
    FieldSquare(&b, &point->y);
    FieldSquare(&c, &point->z);
    FieldAdd(&c, &c, &c);
    FieldAdd(&e, &point->x, &point->y);
    FieldSquare(&e, &e);
    FieldAdd(&h, &a, &b);
    FieldSubtract(&e, &e, &h);
    static const Field zero = {{0}};
    FieldSubtract(&h, &zero, &h);
    FieldSubtract(&g, &b, &a);
    FieldSubtract(&f, &g, &c);
    FieldMultiply(&point->x, &e, &f);
    FieldMultiply(&point->y, &g, &h);
    FieldMultiply(&point->z, &f, &g);
    FieldMultiply(&point->t, &e, &h);
}

/* Consecutive mixed additions need the extended T coordinate. The
 * last addition in each row is followed by doubling or conversion. */
static void AddMixed(EdwardsPoint *point, const AffineNiels *q, bool needT)
{
    Field a, b, c, d, e, f, g, h;
    FieldSubtract(&a, &point->y, &point->x);
    FieldMultiply(&a, &a, &q->minus);
    FieldAdd(&b, &point->y, &point->x);
    FieldMultiply(&b, &b, &q->plus);
    FieldMultiply(&c, &point->t, &q->xy2d);
    FieldAdd(&d, &point->z, &point->z);
    FieldSubtract(&e, &b, &a);
    FieldSubtract(&f, &d, &c);
    FieldAdd(&g, &d, &c);
    FieldAdd(&h, &b, &a);
    FieldMultiply(&point->x, &e, &f);
    FieldMultiply(&point->y, &g, &h);
    FieldMultiply(&point->z, &f, &g);
    if (needT)
        FieldMultiply(&point->t, &e, &h);
}

static void Select(AffineNiels *out, unsigned group, u16 digit)
{
    /* A negative top digit selects the complement, then negates the point.
     * Read every entry of this public group regardless of the digit. */
    u16 negative = WordMask(1U ^ (digit >> (COMB_WIDTH - 1)));
    u16 index = (digit ^ negative) & (COMB_ENTRIES - 1U);
    const volatile AffineNiels *table = kComb[group];
    memset(out, 0, sizeof(*out));
    for (u16 row = 0; row < COMB_ENTRIES; row++) {
        u16 difference = row ^ index;
        u16 mask = (u16)(((u16)(difference | (u16)(0U - difference)) >> 15) - 1U);
#ifdef __m68k__
        /* Each entry is three 32-byte fields aligned to a 68000 word. */
        _Static_assert(sizeof(AffineNiels) == 24 * sizeof(u32), "68K comb entry");
        const volatile AffineNiels *src = &table[row];
        AffineNiels *dest = out;
        u32 word, fullMask = (u32)(int32_t)(int16_t)mask;
        __asm__ volatile(
            ".rept 24\n\t"
            "move.l (%[src])+,%[word]\n\t"
            "and.l %[mask],%[word]\n\t"
            "or.l %[word],(%[dest])+\n\t"
            ".endr"
            : [src] "+&a"(src), [dest] "+&a"(dest), [word] "=&d"(word)
            : [mask] "d"(fullMask) : "cc", "memory");
#else
        for (unsigned i = 0; i < LIMBS; i++) {
            out->plus.limb[i] |= table[row].plus.limb[i] & mask;
            out->minus.limb[i] |= table[row].minus.limb[i] & mask;
            out->xy2d.limb[i] |= table[row].xy2d.limb[i] & mask;
        }
#endif
    }
    /* Edwards negation swaps Y+X and Y-X and negates t = 2dXY.
     * For canonical t, ~t - 37 = 2p - t fits without a borrow. */
    for (unsigned i = 0; i < LIMBS; ++i) {
        u16 delta = (out->plus.limb[i] ^ out->minus.limb[i]) & negative;
        out->plus.limb[i] ^= delta;
        out->minus.limb[i] ^= delta;
        out->xy2d.limb[i] ^= negative;
    }
    SubtractWord(&out->xy2d, negative & 37U);
}

void PalmTlsX25519FixedBase(uint8_t output[32], const uint8_t scalar[32],
    const uint8_t projectiveScale[32])
{
    struct {
        uint8_t scalar[sizeof(kCombBias)];
        EdwardsPoint point;
        AffineNiels addend;
    } work = {0};

    ClampScalar(work.scalar, scalar);
    /* If bit i of (k + bias)/2 is b[i], the signed digits contribute
     * sum((2*b[i]-1)*2^i) = k - order. Clamping makes k even, so the
     * low bit of the biased scalar is zero. Skip it when gathering bits. */
    u16 carry = 0;
    for (unsigned i = 0; i < sizeof(work.scalar); ++i) {
        carry += work.scalar[i] + kCombBias[i];
        work.scalar[i] = (uint8_t)carry;
        carry >>= 8;
    }

    /* The first doubling of the blinded identity is redundant. */
    DecodeField(&work.point.z, projectiveScale);
    work.point.y = work.point.z;
    for (int row = COMB_ROWS - 1; row >= 0; --row) {
        if (row != COMB_ROWS - 1)
            Double(&work.point);
        for (unsigned group = 0; group < COMB_GROUPS; ++group) {
            u16 digit = 0;
            for (unsigned tooth = 0; tooth < COMB_WIDTH; ++tooth) {
                unsigned bit = 1U + (unsigned)row + (group * COMB_WIDTH + tooth) * COMB_ROWS;
                digit |= ((work.scalar[bit / 8] >> (bit % 8)) & 1U) << tooth;
            }
            Select(&work.addend, group, digit);
            AddMixed(&work.point, &work.addend, group + 1U < COMB_GROUPS);
        }
    }

    /* Convert Edwards y = Y/Z to the Montgomery u = (Z+Y)/(Z-Y). */
    FieldSubtract(&work.point.x, &work.point.z, &work.point.y);
    FieldInvert(&work.point.x, &work.point.x);
    FieldAdd(&work.point.y, &work.point.z, &work.point.y);
    FieldMultiply(&work.point.y, &work.point.y, &work.point.x);
    EncodeField(output, &work.point.y);

    ClearWork(&work, sizeof(work));
}

typedef struct { Field x, z; } MontgomeryPoint;

/* Compute AA + a24*E in one pass. Since a24 = 2^16 + 56129,
 * each limb of E also contributes to the next carry. The carry is at
 * most 121665 and 56129*65535 + 65535 + 121665 fits in a long. */
static void FieldMultiplyAddA24(Field *out, const Field *e, const Field *aa)
{
    u32 carry = 0;
#ifdef __m68k__
    const u16 *src = e->limb, *addend = aa->limb;
    u16 *dest = out->limb;
    u32 limb = 0, term;
    __asm__ volatile(
        ".rept 16\n\t"
        "move.w (%[src])+,%[limb]\n\t"
        "move.w %[limb],%[term]\n\t"
        "mulu.w %[factor],%[term]\n\t"
        "add.l %[term],%[carry]\n\t"
        "add.w (%[addend])+,%[carry]\n\t"
        "move.w %[carry],(%[dest])+\n\t"
        "move.w %[zero],%[carry]\n\t"
        "swap %[carry]\n\t"
        "addx.l %[limb],%[carry]\n\t"
        ".endr"
        : [dest] "+&a"(dest), [src] "+&a"(src), [addend] "+&a"(addend),
          [limb] "+&d"(limb), [term] "=&d"(term), [carry] "+&d"(carry)
        : [factor] "d"((u16)56129), [zero] "d"((u16)0) : "cc", "memory");
#else
    for (unsigned i = 0; i < LIMBS; i++) {
        u16 limb = e->limb[i];
        u32 word = (u32)limb * 56129U + aa->limb[i] + carry;
        out->limb[i] = (u16)word;
        carry = (word >> 16) + limb;
    }
#endif
    u16 overflow = AddWord(out, carry * 38UL);
    /* If the first correction wrapped, the residue is below 121665*38.
     * The last +38 can only affect the first two limbs. */
    u32 low = (u32)out->limb[0] + 38U * overflow;
    out->limb[0] = (u16)low;
    out->limb[1] += (u16)(low >> 16);
}

static void SwapPoints(MontgomeryPoint *left, MontgomeryPoint *right, u16 bit)
{
    u16 mask = WordMask(bit);
#ifdef __m68k__
    /* A Montgomery point occupies sixteen aligned longs. The XOR exchange
     * is independent of word order and visits both complete points. */
    _Static_assert(sizeof(MontgomeryPoint) == 16 * sizeof(u32), "68K point swap");
    u32 word, delta, fullMask = (u32)(int32_t)(int16_t)mask;
    __asm__ volatile(
        ".rept 16\n\t"
        "move.l (%[left]),%[word]\n\t"
        "move.l (%[right]),%[delta]\n\t"
        "eor.l %[word],%[delta]\n\t"
        "and.l %[mask],%[delta]\n\t"
        "eor.l %[delta],%[word]\n\t"
        "move.l %[word],(%[left])+\n\t"
        "eor.l %[delta],(%[right])+\n\t"
        ".endr"
        : [left] "+&a"(left), [right] "+&a"(right), [word] "=&d"(word), [delta] "=&d"(delta)
        : [mask] "d"(fullMask) : "cc", "memory");
#else
    for (unsigned i = 0; i < LIMBS; i++) {
        u16 x = (left->x.limb[i] ^ right->x.limb[i]) & mask;
        u16 z = (left->z.limb[i] ^ right->z.limb[i]) & mask;
        left->x.limb[i] ^= x;
        right->x.limb[i] ^= x;
        left->z.limb[i] ^= z;
        right->z.limb[i] ^= z;
    }
#endif
}

/* Double (X:Z) from its sum X+Z and difference X-Z. Both fields are scratch. */
static void DoubleFromSumDifference(MontgomeryPoint *left, Field *a, Field *b)
{
    FieldSquare(a, a);                            /* AA */
    FieldSquare(b, b);                            /* BB */
    FieldMultiply(&left->x, a, b);
    FieldSubtract(b, a, b);                      /* E */
    FieldMultiplyAddA24(&left->z, b, a);
    FieldMultiply(&left->z, b, &left->z);
}

/* RFC 7748 §5 differential addition and doubling. The peer coordinate
 * is the fixed difference of the two ladder points throughout. */
static void LadderStep(MontgomeryPoint *left, MontgomeryPoint *right, const Field *peer)
{
    Field a, b, c, d;
    FieldAdd(&a, &left->x, &left->z);
    FieldSubtract(&b, &left->x, &left->z);
    FieldAdd(&c, &right->x, &right->z);
    FieldSubtract(&d, &right->x, &right->z);
    FieldMultiply(&d, &d, &a);                      /* DA */
    FieldMultiply(&c, &c, &b);                      /* CB */
    FieldAdd(&right->x, &d, &c);
    FieldSubtract(&right->z, &d, &c);
    FieldSquare(&right->x, &right->x);
    FieldSquare(&right->z, &right->z);
    FieldMultiplyByPublic(&right->z, &right->z, peer);
    DoubleFromSumDifference(left, &a, &b);
}

/* As in the portable ladder, store k XOR (2*k) XOR mask. The transitions
 * between scalar bits are masked, and each iteration ends with the mask
 * used by the following iteration already applied to the point order. */
static void MaskTransitions(uint8_t scalar[32], const uint8_t mask[32])
{
    u16 carry = 0;
    for (unsigned i = 0; i < 32; i++) {
        uint8_t byte = scalar[i];
        scalar[i] = byte ^ (uint8_t)((byte << 1) | carry) ^ mask[i];
        carry = byte >> 7;
    }
}

static u16 ScalarBit(const uint8_t bytes[32], unsigned bit)
{
    return (bytes[bit >> 3] >> (bit & 7U)) & 1U;
}

bool PalmTlsX25519Agree(uint8_t output[32], const uint8_t scalar[32],
    const uint8_t peer[32], const uint8_t projectiveScale[32], const uint8_t swapMask[32])
{
    struct {
        uint8_t scalar[32];
        MontgomeryPoint left, right;
        Field peer;
    } work;

    ClampScalar(work.scalar, scalar);
    MaskTransitions(work.scalar, swapMask);
    DecodeField(&work.peer, peer);
    work.peer.limb[LIMBS - 1] &= 0x7fff;

#ifdef PALM_WOLFSSL_68K_X25519
    PalmTlsEcdheProfileEnter(palmTlsEcdheMultiply);
#endif
    /* Scaled infinity (1:0) and scaled peer (u:1). */
    memset(&work.left.z, 0, sizeof(work.left.z));
    DecodeField(&work.right.z, projectiveScale);
    work.left.x = work.right.z;
    FieldMultiplyByPublic(&work.right.x, &work.right.z, &work.peer);
    SwapPoints(&work.left, &work.right, ScalarBit(swapMask, 255));
    for (unsigned bit = 255; bit > 3; bit--) {
        SwapPoints(&work.left, &work.right, ScalarBit(work.scalar, bit));
        LadderStep(&work.left, &work.right, &work.peer);
        SwapPoints(&work.left, &work.right, ScalarBit(swapMask, bit - 1));
    }
    /* Clamping clears bits 2..0. Undo the last masked transition into
     * bit 2 in the usual way, then only the three doublings can reach
     * the result. The companion point is no longer needed. */
    SwapPoints(&work.left, &work.right, ScalarBit(work.scalar, 3));
    for (unsigned i = 0; i < 3; ++i) {
        Field sum, difference;
        FieldAdd(&sum, &work.left.x, &work.left.z);
        FieldSubtract(&difference, &work.left.x, &work.left.z);
        DoubleFromSumDifference(&work.left, &sum, &difference);
    }
#ifdef PALM_WOLFSSL_68K_X25519
    PalmTlsEcdheProfileLeave();
    PalmTlsEcdheProfileEnter(palmTlsEcdheMap);
#endif
    FieldInvert(&work.left.z, &work.left.z);
    FieldMultiply(&work.left.x, &work.left.x, &work.left.z);
    EncodeField(output, &work.left.x);
#ifdef PALM_WOLFSSL_68K_X25519
    PalmTlsEcdheProfileLeave();
#endif
    ClearWork(&work, sizeof(work));

    uint8_t nonzero = 0;
    for (unsigned i = 0; i < 32; i++) nonzero |= output[i];
    return nonzero != 0;
}

#ifdef PALM_WOLFSSL_68K_X25519
/* Reserve 253 random bits for the scale. Setting bit 253 and clearing
 * the two higher bits guarantees a nonzero field element below p. */
static int RandomBlinding(WC_RNG *rng, uint8_t *bytes, unsigned size)
{
    int ret = wc_RNG_GenerateBlock(rng, bytes, size);
    if (ret == 0)
        bytes[31] = (bytes[31] & 0x1f) | 0x20;
    return ret;
}

int PalmTlsX25519MakePublic(uint8_t *publicKey, const uint8_t *scalar, WC_RNG *rng)
{
    uint8_t scale[32];
    int ret = RandomBlinding(rng, scale, sizeof(scale));
    if (ret == 0)
        PalmTlsX25519FixedBase(publicKey, scalar, scale);
    ClearWork(scale, sizeof(scale));
    return ret;
}

int PalmTlsX25519SharedSecret(uint8_t *out, const uint8_t *scalar, const uint8_t *peer,
    WC_RNG *rng)
{
    uint8_t blinding[64];
    int ret = RandomBlinding(rng, blinding, sizeof(blinding));
    if (ret == 0 && !PalmTlsX25519Agree(out, scalar, peer, blinding, blinding + 32))
        ret = ECC_OUT_OF_RANGE_E;
    ClearWork(blinding, sizeof(blinding));
    return ret;
}
#endif
