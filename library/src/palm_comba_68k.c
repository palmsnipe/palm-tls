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

void PalmCombaSquarePublic8(void *product, const void *input)
{
    CombaWord *out = (CombaWord *)product + 16;
    uint32_t low, carry, term;
    uint16_t high;
    __asm__ volatile(
        COMBA_BEGIN
        /* Every interior column has at least one off-diagonal term.
         * Initialize the accumulator with it, then double only the
         * off-diagonal sum before adding the carry and any diagonal. */
        "movea.l %[low],%[carry]\n\t"
        COMBA_TERM("%[low]")
        ".rept (.Lk%= + 1)/2 - .Li%=\n\t"
        COMBA_ADD_TERM
        ".endr\n\t"
        "add.l %[low],%[low]\n\t"
        "addx.w %[high],%[high]\n\t"
        "add.l %[carry],%[low]\n\t"
        "addx.w %[zero],%[high]\n\t"
        ".if (.Lk%= & 1) == 0\n\t"
        COMBA_ADD_TERM
        ".endif\n\t"
        COMBA_END
        : [out] "+&a"(out), [low] "=&d"(low), [high] "=&d"(high),
          [term] "=&d"(term), [carry] "=&a"(carry)
        : [left] "a"(input), [right] "a"(input), [zero] "d"((uint16_t)0) : COMBA_CLOBBERS);
}
