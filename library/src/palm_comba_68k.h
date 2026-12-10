/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PALM_COMBA_68K_H
#define PALM_COMBA_68K_H

/* Inputs are eight low-first words, output is sixteen big-endian words.
 * Only right supplies timing-sensitive MULU sources. Output must be
 * separate from the inputs. */
void PalmCombaMultiplyPublic8(void *product, const void *lhs, const void *rhs);

/* Exact 256-bit operations on sixteen low-first input words. The output
 * contains 32 big-endian words and must be separate from the inputs.
 * The private kernels balance the source-word population of every MULU pair.
 * PalmMultiplyByPublic256 requires a public right operand. */
void PalmMultiplyPrivate256(void *product, const void *left, const void *right);
void PalmSquarePrivate256(void *product, const void *value);
void PalmMultiplyByPublic256(void *product, const void *left, const void *right);

#endif
