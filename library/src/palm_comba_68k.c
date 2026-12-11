/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdint.h>
#include "palm_comba_68k.h"

/* wolfSSL mp_digit and uint16_t are distinct 16-bit types under -mshort. */
typedef uint16_t CombaWord __attribute__((may_alias));

/* A column contains products left[i]*right[j] with i+j=k. Cache three
 * left limbs in address registers and four right limbs in data registers.
 * Only the public right operand may be the source of a MULU. MOVEM.W
 * sign-extends the words, but only their low halves are consumed. */
#define COMBA_TERM(dest) \
    ".if .Li%= == 1\n\t" \
    "move.w %%a2," dest "\n\t" \
    ".elseif .Li%= == 2\n\t" \
    "move.w %%a3," dest "\n\t" \
    ".elseif .Li%= == 3\n\t" \
    "move.w %%a4," dest "\n\t" \
    ".else\n\t" \
    "move.w (2*.Li%=)(%[left])," dest "\n\t" \
    ".endif\n\t" \
    ".set .Lj%=,.Lk%=-.Li%=\n\t" \
    ".if .Lj%= == 7\n\t" \
    "mulu.w %%d7," dest "\n\t" \
    ".elseif .Lj%= == 6\n\t" \
    "mulu.w %%d6," dest "\n\t" \
    ".elseif .Lj%= == 5\n\t" \
    "mulu.w %%d5," dest "\n\t" \
    ".elseif .Lj%= == 4\n\t" \
    "mulu.w %%d4," dest "\n\t" \
    ".else\n\t" \
    "mulu.w (2*.Lj%=)(%[right])," dest "\n\t" \
    ".endif\n\t" \
    ".set .Li%=,.Li%=+1\n\t"

#define COMBA_ADD_TERM \
    COMBA_TERM("%[term]") \
    "add.l %[term],%[low]\n\t" \
    "addx.w %[zero],%[high]\n\t"

/* Start with x[0]*y[0] and consume columns 1..13. The final product
 * plus the incoming carry fits in a long since the result is 256 bits. */
#define COMBA_BEGIN \
    "movem.w 2(%[left]),%%a2-%%a4\n\t" \
    "movem.w 8(%[right]),%%d4-%%d7\n\t" \
    ".set .Lk%=,0\n\t" \
    ".set .Li%=,0\n\t" \
    COMBA_TERM("%[low]") \
    "move.w %[low],-(%[out])\n\t" \
    "move.w %[zero],%[low]\n\t" \
    "swap %[low]\n\t" \
    ".set .Lk%=,1\n\t" \
    ".rept 13\n\t" \
    ".set .Li%=,0\n\t" \
    ".if .Lk%= > 7\n\t" \
    ".set .Li%=,.Lk%=-7\n\t" \
    ".endif\n\t" \
    "moveq #0,%[high]\n\t"
#define COMBA_END \
    "move.w %[low],-(%[out])\n\t" \
    "move.w %[high],%[low]\n\t" \
    "swap %[low]\n\t" \
    ".set .Lk%=,.Lk%=+1\n\t" \
    ".endr\n\t" \
    ".set .Li%=,7\n\t" \
    COMBA_TERM("%[term]") \
    "add.l %[term],%[low]\n\t" \
    "move.l %[low],-(%[out])"

#define COMBA_CLOBBERS "a2", "a3", "a4", "d4", "d5", "d6", "d7", "cc", "memory"

void PalmCombaMultiplyPublic8(void *product, const void *lhs, const void *rhs)
{
    CombaWord *out = (CombaWord *)product + 16;
    uint32_t low, term;
    uint16_t high;
    __asm__ volatile(
        COMBA_BEGIN
        ".rept .Lk%= - 2*.Li%= + 1\n\t"
        COMBA_ADD_TERM
        ".endr\n\t"
        COMBA_END
        : [out] "+&a"(out), [low] "=&d"(low), [high] "=&d"(high), [term] "=&d"(term)
        : [left] "a"(lhs), [right] "a"(rhs), [zero] "d"((uint16_t)0) : COMBA_CLOBBERS);
}

typedef CombaWord u16;
typedef uint32_t u32;
enum { LIMBS = 16, HALF_LIMBS = LIMBS / 2 };

/* Split the 64-bit left operand into 32-bit halves L and H. Accumulate
 * L*R and H*(~R)+H in parallel. Each pair of MULUs reads complementary
 * source words, giving a constant combined source population count.
 * H*R = (H << 64) - (H*(~R)+H), so one subtraction combines both rows.
 * A column has at most two terms. The largest first product is 0xfffe0001.
 * Carry plus the optional H limb is at most 0x1fffe, so only the second
 * product can overflow 32 bits. Its carry is still in X when we store. */
static inline __attribute__((always_inline)) void MultiplyPrivate64(
    u16 *out, const u16 *left, const u16 *right)
{
    /* Cache a,b,c,d in A2,A3,left,right. Each right-hand word in
     * D4..D7 is used for a and c first, then in reverse order for d
     * and b in the next column. Leave it complemented between uses. */
    __asm__ volatile(
        "movem.w (%[right]),%%d4-%%d7\n\t"
        "movem.w (%[left]),%%a2-%%a3\n\t"
        "movea.w 6(%[left]),%[right]\n\t"
        "movea.w 4(%[left]),%[left]\n\t"
        /* Start both rows directly with their first product. */
        "move.w %%a2,%%d0\n\t"
        "mulu.w %%d4,%%d0\n\t"
        "not.w %%d4\n\t"
        "move.w %[left],%%d1\n\t"
        "mulu.w %%d4,%%d1\n\t"
        "moveq #0,%%d2\n\t"
        "move.w %[left],%%d2\n\t"
        "add.l %%d2,%%d1\n\t"
        "move.w %%d0,14(%[out])\n\t"
        "move.w %%d1,%%d3\n\t"
        "swap %%d3\n\t"
        "clr.w %%d0\n\t"
        "clr.w %%d1\n\t"
        "swap %%d0\n\t"
        "swap %%d1\n\t"
        "move.w %[right],%%d2\n\t"
        "add.l %%d2,%%d1\n\t"
        /* Pack the completed columns into freed source registers.
         * SUBX.W followed by NEG.W replaces just the low word with X,
         * which becomes bit 16 of the next carry after SWAP. */
        ".macro column%= cur, prev, upper, first=0\n\t"
        "move.w %%a2,%%d2\n\t"
        "mulu.w \\cur,%%d2\n\t"
        "add.l %%d2,%%d0\n\t"
        "not.w \\cur\n\t"
        "move.w %[left],%%d2\n\t"
        "mulu.w \\cur,%%d2\n\t"
        "add.l %%d2,%%d1\n\t"
        "move.w %[right],%%d2\n\t"
        "mulu.w \\prev,%%d2\n\t"
        "add.l %%d2,%%d1\n\t"
        "move.w %%d1,\\upper\n\t"
        "swap \\upper\n\t"
        "subx.w %%d1,%%d1\n\t"
        "neg.w %%d1\n\t"
        "swap %%d1\n\t"
        "not.w \\prev\n\t"
        "move.w %%a3,%%d2\n\t"
        "mulu.w \\prev,%%d2\n\t"
        "add.l %%d2,%%d0\n\t"
        ".if \\first\n\t"
        "move.w %%d0,12(%[out])\n\t"
        ".else\n\t"
        "move.w %%d0,%%d5\n\t"
        "swap %%d5\n\t"
        ".endif\n\t"
        "subx.w %%d0,%%d0\n\t"
        "neg.w %%d0\n\t"
        "swap %%d0\n\t"
        ".endm\n\t"
        "column%= %%d5,%%d4,%%d3,1\n\t"
        "column%= %%d6,%%d5,%%d4\n\t"
        "column%= %%d7,%%d6,%%d4\n\t"
        ".purgem column%=\n\t"
        /* The last products plus their carries fit in two longs. */
        "move.w %[right],%%d2\n\t"
        "mulu.w %%d7,%%d2\n\t"
        "add.l %%d2,%%d1\n\t"
        "not.w %%d7\n\t"
        "move.w %%a3,%%d2\n\t"
        "mulu.w %%d7,%%d2\n\t"
        "add.l %%d2,%%d0\n\t"
        /* Subtract the correction D1:D4:D3 from H:D0:D5. The bottom
         * 32 bits of L*R are already in the result. */
        "move.w %[right],%%d2\n\t"
        "swap %%d2\n\t"
        "move.w %[left],%%d2\n\t"
        "sub.l %%d3,%%d5\n\t"
        "subx.l %%d4,%%d0\n\t"
        "subx.l %%d1,%%d2\n\t"
        "move.l %%d5,8(%[out])\n\t"
        "move.l %%d0,4(%[out])\n\t"
        "move.l %%d2,(%[out])"
        : [left] "+&a"(left), [right] "+&a"(right)
        : [out] "a"(out)
        : "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "a2", "a3", "cc", "memory");
}

/* Take |low - high|. The final borrow supplies both the XOR mask
 * and the initial X for two's-complement negation. */
static inline __attribute__((always_inline)) u16 QuarterDifference(
    u16 *out, const u16 *in)
{
    u32 a, b, t, sign;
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
        "subx.l %[sign],%[sign]\n\t"
        "eor.l %[sign],%[a]\n\t"
        "addx.l %[zero],%[a]\n\t"
        "eor.l %[sign],%[b]\n\t"
        "addx.l %[zero],%[b]\n\t"
        "swap %[a]\n\t"
        "swap %[b]\n\t"
        "move.l %[a],(%[out])\n\t"
        "move.l %[b],4(%[out])"
        : [a] "=&d"(a), [b] "=&d"(b), [t] "=&d"(t), [sign] "=&d"(sign)
        : [out] "a"(out), [in] "a"(in), [zero] "d"((u32)0) : "cc", "memory");
    return sign & 1U;
}

/* Add lowProduct + highProduct +/- the difference product at bit 64.
 * The sign-extended accumulator also works when the difference is zero. */
static inline __attribute__((always_inline)) void CombineQuarterProducts(
    u16 *out, const u16 *middle, u16 addDifference)
{
    u32 high, tmp;
    u32 mask = 0UL - (1U ^ addDifference);
    __asm__ volatile(
        "movem.l (%[mid]),%%d1-%%d4\n\t"
        /* A square always subtracts its difference square. The assembler
         * selects this shorter prefix when the caller supplies constant zero. */
        ".if %c[alwaysSubtract]\n\t"
        "neg.l %%d4\n\t"
        "negx.l %%d3\n\t"
        "negx.l %%d2\n\t"
        "negx.l %%d1\n\t"
        "subx.l %[high],%[high]\n\t"
        ".else\n\t"
        "move.l %[sign],%[high]\n\t"
        "move.l %[sign],%[tmp]\n\t"
        "lsr.w #1,%[tmp]\n\t"
        ".irp reg,d4,d3,d2,d1\n\t"
        "eor.l %[sign],%%\\reg\n\t"
        "addx.l %[zero],%%\\reg\n\t"
        ".endr\n\t"
        "addx.l %[zero],%[high]\n\t"
        ".endif\n\t"
        /* Add the low product, high product, then the destination span. */
        ".irp offset,16,0,8\n\t"
        "add.l (\\offset+12)(%[out]),%%d4\n\t"
        "move.l (\\offset+8)(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d3\n\t"
        "move.l (\\offset+4)(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d2\n\t"
        "move.l \\offset(%[out]),%[tmp]\n\t"
        "addx.l %[tmp],%%d1\n\t"
        "addx.w %[zero],%[high]\n\t"
        ".endr\n\t"
        "movem.l %%d1-%%d4,8(%[out])\n\t"
        "ext.l %[high]\n\t"
        "add.l %[high],4(%[out])\n\t"
        "move.l (%[out]),%[tmp]\n\t"
        "addx.l %[zero],%[tmp]\n\t"
        "move.l %[tmp],(%[out])"
        : [high] "=&d"(high), [tmp] "=&d"(tmp)
        : [out] "a"(out), [mid] "a"(middle),
          [sign] "d"(mask), [zero] "d"((u32)0),
          [alwaysSubtract] "i"(__builtin_constant_p(addDifference) && addDifference == 0)
        : "d1", "d2", "d3", "d4", "cc", "memory");
}

/* With B=2^64, multiply each end and the signed differences. The middle
 * coefficient is lowProduct + highProduct - (lowA-highA)*(lowB-highB).
 * Its carries continue into the top quarter of the 256-bit result. */
static void MultiplyHalf(u16 *out, const u16 *left, const u16 *right)
{
    u16 middle[8], leftDiff[4], rightDiff[4];
    u16 leftNegative = QuarterDifference(leftDiff, left);
    u16 rightNegative = QuarterDifference(rightDiff, right);
    MultiplyPrivate64(out + 8, left, right);
    MultiplyPrivate64(out, left + 4, right + 4);
    MultiplyPrivate64(middle, leftDiff, rightDiff);

    CombineQuarterProducts(out, middle, leftNegative ^ rightNegative);
}

/* For a,b,c,d in base 2^16, the cross terms have odd columns ab,
 * ad+bc, cd and even columns ac, bd. Generate all ten products in five
 * pairs with complementary MULU sources. Only b and d multiply a
 * complemented source, so 65535*b and 65535*d undo every complement. */
static inline __attribute__((always_inline)) void SquarePrivate64(
    u16 *out, const u16 *value)
{
    u32 bCorrection, dCorrection, ac;
    __asm__ volatile(
        /* D4..D7 start as a,b,c,d. Keep both corrections in address registers. */
        "movem.w (%[x]),%%d4-%%d7\n\t"
        "moveq #0,%%d0\n\t"
        "move.w %%d5,%%d0\n\t"
        "move.l %%d0,%%d1\n\t"
        "swap %%d1\n\t"
        "sub.l %%d0,%%d1\n\t"
        "movea.l %%d1,%[bCorrection]\n\t"
        "move.w %%d7,%%d0\n\t"
        "move.l %%d0,%%d1\n\t"
        "swap %%d1\n\t"
        "sub.l %%d0,%%d1\n\t"
        "movea.l %%d1,%[dCorrection]\n\t"
        /* Save ac and start the middle odd column with ad. */
        "move.w %%d6,%%d0\n\t"
        "mulu.w %%d4,%%d0\n\t"
        "movea.l %%d0,%[ac]\n\t"
        "not.w %%d4\n\t"
        "move.w %%d7,%%d0\n\t"
        "mulu.w %%d4,%%d0\n\t"
        "move.l %[dCorrection],%%d2\n\t"
        "sub.l %%d0,%%d2\n\t"
        /* Keep the first odd column ab in D3 and the diagonal a^2 in D4. */
        "move.w %%d5,%%d0\n\t"
        "mulu.w %%d4,%%d0\n\t"
        "not.w %%d4\n\t"
        "mulu.w %%d4,%%d4\n\t"
        "move.l %[bCorrection],%%d3\n\t"
        "sub.l %%d0,%%d3\n\t"
        /* Keep the last odd column cd in D1 and the diagonal c^2 in D6. */
        "not.w %%d6\n\t"
        "move.w %%d7,%%d0\n\t"
        "mulu.w %%d6,%%d0\n\t"
        "not.w %%d6\n\t"
        "mulu.w %%d6,%%d6\n\t"
        "move.l %[dCorrection],%%d1\n\t"
        "sub.l %%d0,%%d1\n\t"
        /* Finish the middle odd column ad+bc, passing its overflow to cd. */
        "move.w 4(%[x]),%%d0\n\t"
        "mulu.w %%d5,%%d0\n\t"
        "add.l %%d0,%%d2\n\t"
        "moveq #0,%%d0\n\t"
        "addx.l %%d0,%%d1\n\t"
        "move.w %%d5,%%d0\n\t"
        "not.w %%d5\n\t"
        "mulu.w %%d5,%%d0\n\t"
        "move.l %[bCorrection],%%d5\n\t"
        "sub.l %%d0,%%d5\n\t"
        /* Reuse the b correction register for a^2. D4 is now free for bd. */
        "movea.l %%d4,%[bCorrection]\n\t"
        "move.w 2(%[x]),%%d4\n\t"
        "mulu.w %%d7,%%d4\n\t"
        "move.w %%d7,%%d0\n\t"
        "not.w %%d7\n\t"
        "mulu.w %%d7,%%d0\n\t"
        "move.l %[dCorrection],%%d7\n\t"
        "sub.l %%d0,%%d7\n\t"
        /* Shift the three odd columns left by one limb, then add ac and bd. */
        "moveq #0,%%d0\n\t"
        "swap %%d3\n\t"
        "swap %%d2\n\t"
        "swap %%d1\n\t"
        "move.w %%d1,%%d0\n\t"
        "move.w %%d2,%%d1\n\t"
        "move.w %%d3,%%d2\n\t"
        "clr.w %%d3\n\t"
        "add.l %[ac],%%d2\n\t"
        "addx.l %%d4,%%d1\n\t"
        "moveq #0,%%d4\n\t"
        "addx.l %%d4,%%d0\n\t"
        /* Double the cross terms, then add all four diagonals. */
        "add.l %%d3,%%d3\n\t"
        "addx.l %%d2,%%d2\n\t"
        "addx.l %%d1,%%d1\n\t"
        "addx.l %%d0,%%d0\n\t"
        "add.l %[bCorrection],%%d3\n\t"
        "addx.l %%d5,%%d2\n\t"
        "addx.l %%d6,%%d1\n\t"
        "addx.l %%d7,%%d0\n\t"
        "movem.l %%d0-%%d3,(%[out])"
        : [bCorrection] "=&a"(bCorrection), [dCorrection] "=&a"(dCorrection),
          [ac] "=&a"(ac)
        : [out] "a"(out), [x] "a"(value)
        : "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "cc", "memory");
}

/* 2*low*high = low^2 + high^2 - (low-high)^2. */
static void SquareHalf(u16 *out, const u16 *value)
{
    u16 difference[4], middle[8];
    QuarterDifference(difference, value);
    SquarePrivate64(out + 8, value);
    SquarePrivate64(out, value + 4);
    SquarePrivate64(middle, difference);
    CombineQuarterProducts(out, middle, 0);
}


/* Store |low - high| and return the borrow. Taking the magnitude always
 * visits all eight words, even when the halves are equal. */
static u16 HalfDifference(u16 *out, const u16 *value)
{
    u32 mask;
    /* SWAP places the lower limb of each long in bits 0..15. Keep all
     * four differences in registers. SUBX of a register from itself
     * copies the borrow to a mask and leaves it in X for the initial
     * +1 when negating. MOVE, SWAP and EOR all preserve X. */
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
        "subx.l %[mask],%[mask]\n\t"
        ".irp reg,d0,d1,d2,d3\n\t"
        "eor.l %[mask],%%\\reg\n\t"
        "addx.l %[zero],%%\\reg\n\t"
        "swap %%\\reg\n\t"
        ".endr\n\t"
        "movem.l %%d0-%%d3,(%[out])"
        : [mask] "=&d"(mask)
        : [out] "a"(out), [value] "a"(value), [zero] "d"((u32)0)
        : "d0", "d1", "d2", "d3", "d4", "cc", "memory");
    return mask & 1U;
}

/* The middle coefficient is lowProduct + highProduct minus the signed
 * difference product. It can take 257 bits. Add it at bit 128 and carry
 * through the rest of the product on a fixed schedule. */
static void CombineHalfProducts(u16 product[2 * LIMBS], u16 middle[LIMBS + 1], u16 subtract)
{
    u16 mask = (u16)(0U - subtract);
    const u16 *low = product + 2 * LIMBS, *high = product + LIMBS;
    u16 *mid = middle + LIMBS, *dest = product + LIMBS + HALF_LIMBS;
    u32 sign = (u32)(int32_t)(int16_t)mask, word, rhs;
    u16 carry = subtract, top = 0;
    /* Start with low + (difference XOR sign) + subtract. Save each
     * overflow before starting the next 256-bit addition. */
    __asm__ volatile(
        "lsr.w #1,%[carry]\n\t"
        ".rept 8\n\t"
        "move.l -(%[mid]),%[word]\n\t"
        "eor.l %[sign],%[word]\n\t"
        "move.l -(%[low]),%[rhs]\n\t"
        "addx.l %[rhs],%[word]\n\t"
        "move.l %[word],(%[mid])\n\t"
        ".endr\n\t"
        "addx.w %[zero],%[top]\n\t"
        "lea 32(%[mid]),%[mid]\n\t"
        "add.w %[zero],%[carry]\n\t"
        ".rept 8\n\t"
        "addx.l -(%[high]),-(%[mid])\n\t"
        ".endr\n\t"
        "addx.w %[zero],%[top]\n\t"
        "lea 32(%[mid]),%[mid]\n\t"
        "add.w %[zero],%[carry]\n\t"
        ".rept 8\n\t"
        "addx.l -(%[mid]),-(%[dest])\n\t"
        ".endr\n\t"
        "addx.w %[zero],%[top]\n\t"
        "sub.w %[subtract],%[top]\n\t"
        "add.w %[top],-(%[dest])\n\t"
        ".rept 3\n\t"
        "move.l -(%[dest]),%[word]\n\t"
        "addx.l %[zero],%[word]\n\t"
        "move.l %[word],(%[dest])\n\t"
        ".endr\n\t"
        "move.w -(%[dest]),%[word]\n\t"
        "addx.w %[zero],%[word]\n\t"
        "move.w %[word],(%[dest])"
        : [low] "+&a"(low), [high] "+&a"(high), [mid] "+&a"(mid), [dest] "+&a"(dest),
          [carry] "+&d"(carry), [top] "+&d"(top), [word] "=&d"(word), [rhs] "=&d"(rhs)
        : [sign] "d"(sign), [subtract] "d"(subtract), [zero] "d"((u32)0) : "cc", "memory");
}

typedef void (*HalfMultiply)(u16 *, const u16 *, const u16 *);

static inline __attribute__((always_inline)) void MultiplyWith(u16 *product,
    const u16 *left, const u16 *right, HalfMultiply multiply)
{
    u16 middle[LIMBS + 1];
    u16 leftDiff[HALF_LIMBS], rightDiff[HALF_LIMBS];
    u16 leftBorrow = HalfDifference(leftDiff, left);
    u16 rightBorrow = HalfDifference(rightDiff, right);
    multiply(product + LIMBS, left, right);
    multiply(product, left + HALF_LIMBS, right + HALF_LIMBS);
    multiply(middle, leftDiff, rightDiff);
    CombineHalfProducts(product, middle, (u16)(1U ^ leftBorrow ^ rightBorrow));
}

void PalmMultiplyPrivate256(void *product, const void *left, const void *right)
{
    MultiplyWith(product, left, right, MultiplyHalf);
}

static void MultiplyPeerHalf(u16 *out, const u16 *left, const u16 *right)
{
    PalmCombaMultiplyPublic8(out, left, right);
}

void PalmMultiplyByPublic256(void *product, const void *left, const void *right)
{
    MultiplyWith(product, left, right, MultiplyPeerHalf);
}

void PalmSquarePrivate256(void *result, const void *input)
{
    u16 *product = result;
    const u16 *value = input;
    u16 middle[LIMBS + 1], difference[HALF_LIMBS];
    HalfDifference(difference, value);
    SquareHalf(product + LIMBS, value);
    SquareHalf(product, value + HALF_LIMBS);
    SquareHalf(middle, difference);
    CombineHalfProducts(product, middle, 1);
}
