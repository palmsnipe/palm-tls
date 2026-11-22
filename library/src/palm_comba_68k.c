/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdint.h>
#include "palm_comba_68k.h"

/* wolfSSL mp_digit and uint16_t are distinct 16-bit types under -mshort. */
typedef uint16_t CombaWord __attribute__((may_alias));

/* The assembler expands the eight-word Comba columns. A word product
 * uses .Lword and .Lcolumn to choose its operands and advances .Lword
 * after adding the product to the 48-bit accumulator. Write low words
 * first by predecrement so the result is in native big-endian order. */
#define PALM_COMBA_8_COLUMNS \
    ".set .Lcolumn%=,0\n\t" \
    ".rept 15\n\t" \
    ".set .Lfirst%=,0\n\t" \
    ".if .Lcolumn%= > 7\n\t" \
    ".set .Lfirst%=,.Lcolumn%= - 7\n\t" \
    ".endif\n\t" \
    ".set .Lword%=,.Lfirst%=\n\t" \
    "moveq #0,%[high]\n\t"
#define PALM_COMBA_8_ACCUMULATE \
    "add.l %[term],%[low]\n\taddx.w %[zero],%[high]\n\t" \
    ".set .Lword%=,.Lword%= + 1\n\t"
#define PALM_COMBA_8_STORE_COLUMN \
    "move.w %[low],-(%[out])\n\t" \
    "move.w %[high],%[low]\n\tswap %[low]\n\t"

#define PALM_COMBA_8_MULTIPLY(WORD_PRODUCT) \
    PALM_COMBA_8_COLUMNS \
    ".rept .Lcolumn%= - 2*.Lfirst%= + 1\n\t" \
    WORD_PRODUCT \
    ".endr\n\t" \
    PALM_COMBA_8_STORE_COLUMN \
    ".set .Lcolumn%=,.Lcolumn%= + 1\n\t" \
    ".endr\n\t" \
    "move.w %[low],-(%[out])"

/* Sum the off-diagonal terms, double the sum, then add the carry and
 * the diagonal. Keeping the carry separate avoids doubling it. */
#define PALM_COMBA_8_SQUARE(WORD_PRODUCT) \
    PALM_COMBA_8_COLUMNS \
    "moveq #0,%[low]\n\t" \
    ".rept (.Lcolumn%= + 1)/2 - .Lfirst%=\n\t" \
    WORD_PRODUCT \
    ".endr\n\t" \
    ".if (.Lcolumn%= + 1)/2 > .Lfirst%=\n\t" \
    "add.l %[low],%[low]\n\taddx.w %[high],%[high]\n\t" \
    ".endif\n\t" \
    "add.l %[carry],%[low]\n\taddx.w %[zero],%[high]\n\t" \
    ".if (.Lcolumn%= & 1) == 0\n\t" \
    WORD_PRODUCT \
    ".endif\n\t" \
    PALM_COMBA_8_STORE_COLUMN \
    "move.l %[low],%[carry]\n\t" \
    ".set .Lcolumn%=,.Lcolumn%= + 1\n\t" \
    ".endr\n\t" \
    "move.w %[carry],-(%[out])"

/* The upper three right limbs account for 21 of the 36 square terms.
 * Keep them in data registers across all columns. */
#define HALF_ADD_PRODUCT \
    "move.w (2*.Lword%=)(%[left]),%[term]\n\t" \
    ".set .Lrhs%=,.Lcolumn%= - .Lword%=\n\t" \
    ".if .Lrhs%= == 7\n\t" \
    "mulu.w %[r7],%[term]\n\t" \
    ".elseif .Lrhs%= == 6\n\t" \
    "mulu.w %[r6],%[term]\n\t" \
    ".elseif .Lrhs%= == 5\n\t" \
    "mulu.w %[r5],%[term]\n\t" \
    ".else\n\t" \
    "mulu.w (2*.Lrhs%=)(%[right]),%[term]\n\t" \
    ".endif\n\t" \
    PALM_COMBA_8_ACCUMULATE

void PalmCombaMultiplyPublic8(void *product, const void *lhs, const void *rhs)
{
    CombaWord *out = product;
    const CombaWord *left = lhs, *right = rhs;
    uint32_t low = 0, term;
    uint16_t high;
    out += 16;
    __asm__ volatile(PALM_COMBA_8_MULTIPLY(HALF_ADD_PRODUCT)
        : [out] "+&a"(out), [low] "+&d"(low), [high] "=&d"(high), [term] "=&d"(term)
        : [left] "a"(left), [right] "a"(right), [zero] "d"((uint16_t)0),
          [r5] "d"(right[5]), [r6] "d"(right[6]), [r7] "d"(right[7]) : "cc", "memory");
}

void PalmCombaSquarePublic8(void *product, const void *input)
{
    CombaWord *out = product;
    const CombaWord *value = input;
    uint32_t low, carry = 0, term;
    uint16_t high;
    out += 16;
    __asm__ volatile(PALM_COMBA_8_SQUARE(HALF_ADD_PRODUCT)
        : [out] "+&a"(out), [carry] "+&d"(carry), [low] "=&d"(low),
          [high] "=&d"(high), [term] "=&d"(term)
        : [left] "a"(value), [right] "a"(value), [zero] "d"((uint16_t)0),
          [r5] "d"(value[5]), [r6] "d"(value[6]), [r7] "d"(value[7]) : "cc", "memory");
}

#undef HALF_ADD_PRODUCT
