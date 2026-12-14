/* Field arithmetic for the ten-limb ref10 representation used by wolfSSL.
 * Limb weights alternate 26 and 25 bits. Arithmetic here follows the same
 * bounded signed input and output representation as fe_mul, fe_sq and fe_sq2.
 * Loop counts and array indices depend only on the public operation. */

typedef signed int EdLimb;
typedef signed long long EdWide;

static inline EdWide EdAccumulate(EdWide sum, EdLimb left, EdLimb biased)
{
#ifdef PALM_ARMLET_HOST_TEST
    return sum + (EdWide)left * (biased - (1 << 30));
#else
    /* Cancel left * 2^30 in the accumulator. Its high word is
     * left >> 2 with sign extension, including for negative limbs. */
    u32 low = (u32)sum, high = (u32)((u64)sum >> 32);
    __asm__("smlal %0, %1, %2, %3\n\t"
            "subs %0, %0, %2, lsl #30\n\t"
            "sbc %1, %1, %2, asr #2"
        : "+&r"(low), "+&r"(high) : "r"(left), "r"(biased) : "cc");
    return (EdWide)(((u64)high << 32) | low);
#endif
}

static inline void EdCarry(EdWide *limbs, u32 index, u32 next, u32 bits,
                           EdLimb factor)
{
    EdWide carry = (limbs[index] + (1U << (bits - 1))) >> bits;
    limbs[index] -= (EdWide)((u64)carry << bits);
    limbs[next] += carry * factor;
}

static u32 Ed25519Field(const volatile u8 *leftP, const volatile u8 *rightP,
                         volatile u8 *outputP, u32 operation, u32 reserved)
{
    EdLimb left[10], right[10];
    EdWide limbs[10];
    u32 square = operation != PALM_TLS_ARMLET_ED25519_MUL;
    if (operation > PALM_TLS_ARMLET_ED25519_SQUARE_DOUBLE || reserved)
        return PALM_TLS_ARMLET_ERROR;

    for (u32 i = 0; i < 10; ++i) {
        left[i] = (EdLimb)ReadBigEndian32(leftP + i * 4);
        /* Add the bias once per limb. Unscaled ref10 inputs are well
         * within +/- 2^30, keeping Rs full-width on early-terminating
         * ARM multipliers even for zero or negative input limbs. */
        EdLimb y = square ? left[i] : (EdLimb)ReadBigEndian32(rightP + i * 4);
        right[i] = y + (1 << 30);
    }

    /* Collect the terms for i + j = n in one wide accumulator. Wrap
     * columns 10..18 only after summing, since 2^255 is 19 modulo p.
     * Scaling a loose limb by 19 before multiplying could overflow. */
    for (u32 n = 0; n < 19; n++) {
        /* For a square, include only i < j, double those terms,
         * then add the diagonal once when n is even. */
        u32 begin = n > 9 ? n - 9 : 0;
        u32 end = square ? (n + 1) / 2 : (n < 10 ? n + 1 : 10);
        EdWide sum = 0;
        for (u32 i = begin; i < end; i++) {
            u32 j = n - i;
            /* Two odd indices carry one extra bit of weight.
             * Only the smaller, odd-numbered limbs need doubling. */
            EdLimb x = left[i];
            if ((i & j & 1U) != 0) x += x;
            sum = EdAccumulate(sum, x, right[j]);
        }
        if (square) {
            sum += sum;
            if (!(n & 1U)) {
                u32 i = n / 2;
                EdLimb x = left[i];
                if (i & 1U) x += x;
                sum = EdAccumulate(sum, x, right[i]);
            }
        }
        if (n < 10) limbs[n] = sum;
        else limbs[n - 10] += 19 * sum;
    }
    if (operation == PALM_TLS_ARMLET_ED25519_SQUARE_DOUBLE)
        for (u32 i = 0; i < 10; ++i) limbs[i] += limbs[i];

    /* Match ref10's carry sequence, including its centered output bounds. */
    EdCarry(limbs, 0, 1, 26, 1);
    EdCarry(limbs, 4, 5, 26, 1);
    EdCarry(limbs, 1, 2, 25, 1);
    EdCarry(limbs, 5, 6, 25, 1);
    EdCarry(limbs, 2, 3, 26, 1);
    EdCarry(limbs, 6, 7, 26, 1);
    EdCarry(limbs, 3, 4, 25, 1);
    EdCarry(limbs, 7, 8, 25, 1);
    EdCarry(limbs, 4, 5, 26, 1);
    EdCarry(limbs, 8, 9, 26, 1);
    EdCarry(limbs, 9, 0, 25, 19);
    EdCarry(limbs, 0, 1, 26, 1);
    for (u32 i = 0; i < 10; ++i)
        WriteBigEndian32(outputP + i * 4, (u32)limbs[i]);
    return PALM_TLS_ARMLET_SUCCESS;
}
