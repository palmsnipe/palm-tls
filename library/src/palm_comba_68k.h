/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PALM_COMBA_68K_H
#define PALM_COMBA_68K_H

/* Inputs are eight low-first words, output is sixteen big-endian words.
 * Only right supplies timing-sensitive MULU sources. Square inputs must
 * be public as well. Output must be separate from the inputs. */
void PalmCombaMultiplyPublic8(void *product, const void *lhs, const void *rhs);
void PalmCombaSquarePublic8(void *product, const void *input);

#endif
