/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PALM_WORD_CHAIN_68K_H
#define PALM_WORD_CHAIN_68K_H

#include <stdint.h>

/* Limbs are least significant first. MOVE preserves X between successive
 * ADDX/SUBX instructions. Return the final carry or borrow as a word mask.
 * Arguments point to sixteen aligned 16-bit words (mp_digit or uint16_t).
 * Each input limb is loaded before the output store, including for aliases. */
#define FIELD_WORD_CHAIN(op) \
    "move.w (%[left])+,%[word]\n\t" \
    op ".w (%[right])+,%[word]\n\t" \
    "move.w %[word],(%[out])+\n\t" \
    ".rept 15\n\t" \
    "move.w (%[left])+,%[word]\n\t" \
    "move.w (%[right])+,%[rhs]\n\t" \
    op "x.w %[rhs],%[word]\n\t" \
    "move.w %[word],(%[out])+\n\t" \
    ".endr\n\t" \
    "subx.w %[word],%[word]"

static uint16_t PalmAddWords16(void *out, const void *left, const void *right)
{
    uint16_t word, rhs;
    __asm__ volatile(FIELD_WORD_CHAIN("add")
        : [out] "+&a"(out), [left] "+&a"(left), [right] "+&a"(right),
          [word] "=&d"(word), [rhs] "=&d"(rhs) : : "cc", "memory");
    return word;
}

static uint16_t PalmSubtractWords16(void *out, const void *left, const void *right)
{
    uint16_t word, rhs;
    __asm__ volatile(FIELD_WORD_CHAIN("sub")
        : [out] "+&a"(out), [left] "+&a"(left), [right] "+&a"(right),
          [word] "=&d"(word), [rhs] "=&d"(rhs) : : "cc", "memory");
    return word;
}
#undef FIELD_WORD_CHAIN

#endif
