/* SPDX-License-Identifier: GPL-3.0-or-later */
typedef struct { mp_digit v[16]; } Fe256;
extern void FeSquarePublic(Fe256 *out, const Fe256 *value);
#include "square-vectors.inc"

static Boolean Run(DmOpenRef db)
{
    if (!Emit(db, "case,sample,ticks,frequency\n")) return false;
    for (UInt16 sample = 0; sample < SQUARE_SAMPLES; sample++) {
        Fe256 value = seeds[sample];
        Show("P-256 public square");
        EvtResetAutoOffTimer();
        UInt32 start = TimGetTicks();
        for (UInt16 i = 0; i < SQUARE_ITERATIONS; i++)
            FeSquarePublic(&value, &value);
        UInt32 elapsed = TimGetTicks() - start;
        if (MemCmp(&value, &expected[sample], sizeof(value)) != 0 ||
            !Sample(db, "p256_square_4096", sample, elapsed))
            return false;
    }
    return true;
}
