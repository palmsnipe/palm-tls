/* SPDX-License-Identifier: GPL-3.0-or-later */
typedef struct { mp_digit v[16]; } Fe256;
typedef struct { Fe256 x, y; } Affine256;
typedef struct { Fe256 x, y, z; } Point256;
extern void PointDoublePublic(Point256 *point);
extern void PointMixedSumPublic(Point256 *sum, const Point256 *point, const Affine256 *addend);
#include "points.inc"

static Boolean Run(DmOpenRef db)
{
    if (!Emit(db, "case,sample,ticks,frequency\n")) return false;
    for (UInt16 sample = 0; sample < SAMPLES; ++sample) {
        Point256 p = initial[sample];
        Show("P-256 public doubling");
        EvtResetAutoOffTimer();
        UInt32 start = TimGetTicks();
        for (UInt16 i = 0; i < COUNT; ++i)
            PointDoublePublic(&p);
        UInt32 elapsed = TimGetTicks() - start;
        if (MemCmp(&p, &doubled[sample], sizeof(p)) != 0 ||
            !Sample(db, "p256_double", sample, elapsed)) return false;

        p = initial[sample];
        Show("P-256 mixed addition");
        EvtResetAutoOffTimer();
        start = TimGetTicks();
        for (UInt16 i = 0; i < COUNT; ++i)
            PointMixedSumPublic(&p, &p, &generator);
        elapsed = TimGetTicks() - start;
        if (MemCmp(&p, &added[sample], sizeof(p)) != 0 ||
            !Sample(db, "p256_add", sample, elapsed)) return false;
    }
    return true;
}
