/* SHA-384 and SHA-512 share this ARMv4T compression function. Register
 * pairs are low half first. For rotations past 32 bits swap the input
 * halves and rotate by the remaining bits. Sigmas go in r2:r3. */
#define SHA512_ROR(lo, hi, n) \
    "mov r2, " #lo ", lsr #" #n "\n\t" \
    "mov r3, " #hi ", lsr #" #n "\n\t" \
    "eor r2, r2, " #hi ", lsl #(32-" #n ")\n\t" \
    "eor r3, r3, " #lo ", lsl #(32-" #n ")\n\t"
#define SHA512_XOR_SHR(lo, hi, n) \
    "eor r2, r2, " #lo ", lsr #" #n "\n\t" \
    "eor r3, r3, " #hi ", lsr #" #n "\n\t" \
    "eor r2, r2, " #hi ", lsl #(32-" #n ")\n\t"
#define SHA512_XOR_ROR(lo, hi, n) \
    SHA512_XOR_SHR(lo, hi, n) \
    "eor r3, r3, " #lo ", lsl #(32-" #n ")\n\t"
#define SHA512_ACCUMULATE \
    "adds r0, r0, r2\n\t" \
    "adc r1, r1, r3\n\t"

/* For each 64-bit rotation, the XOR of its two halves equals the
 * 32-bit rotation of (lo ^ hi), even when the halves swap. Build only
 * the low half directly, then recover the high half with three EORs.
 * x0:y0, x1:y1 and x2:y2 are the source pairs for the three rotations. */
#define SHA512_BIG_SIGMA(x0,y0,n0, x1,y1,n1, x2,y2,n2, tmp) \
    "mov r2, " #x0 ", lsr #" #n0 "\n\t" \
    "eor " #tmp ", " #x0 ", " #y0 "\n\t" \
    "eor r2, r2, " #y0 ", lsl #(32-" #n0 ")\n\t" \
    "eor r2, r2, " #x1 ", lsr #" #n1 "\n\t" \
    "eor r2, r2, " #y1 ", lsl #(32-" #n1 ")\n\t" \
    "eor r2, r2, " #x2 ", lsr #" #n2 "\n\t" \
    "eor r2, r2, " #y2 ", lsl #(32-" #n2 ")\n\t" \
    "eor r3, r2, " #tmp ", ror #" #n0 "\n\t" \
    "eor r3, r3, " #tmp ", ror #" #n1 "\n\t" \
    "eor r3, r3, " #tmp ", ror #" #n2 "\n\t"

/* Use the same identity for sigma1. Form the high half first.
 * SHR6 contributes hi >> 6 there. Its low half also needs hi << 26.
 * The old y is dead after building the high half, so it can hold
 * the XOR without taking an additional register. */
#define SHA512_SMALL_SIGMA1(y, yh) \
    "mov r3, " #yh ", lsr #19\n\t" \
    "eor r3, r3, " #y ", lsl #13\n\t" \
    "eor r3, r3, " #y ", lsr #29\n\t" \
    "eor r3, r3, " #yh ", lsl #3\n\t" \
    "eor " #y ", " #y ", " #yh "\n\t" \
    "eor r3, r3, " #yh ", lsr #6\n\t" \
    "eor r2, r3, " #y ", ror #19\n\t" \
    "eor r2, r2, " #y ", ror #29\n\t" \
    "eor r2, r2, " #y ", lsr #6\n\t" \
    "eor r2, r2, " #yh ", lsl #26\n\t"

/* W[t-16] is in r4:r5. Read W[t-15] and W[t-7] ahead of the write
 * cursor. Alternate r6:r7 and r8:r9 for W[t-2], replacing it with W[t]. */
#define SHA512_NEXT(y, yh) \
    "ldmia r10!, {r0,r1}\n\t" \
    "adds r0, r0, r4\n\t" \
    "adc r1, r1, r5\n\t" \
    "ldmia r11!, {r4,r5}\n\t" \
    SHA512_ROR(r4, r5, 1) \
    SHA512_XOR_ROR(r4, r5, 8) \
    SHA512_XOR_SHR(r4, r5, 7) \
    SHA512_ACCUMULATE \
    SHA512_SMALL_SIGMA1(y, yh) \
    "adds " #y ", r0, r2\n\t" \
    "adc " #yh ", r1, r3\n\t" \
    "stmia r12!, {" #y "," #yh "}\n\t"

/* The assembler can address the first slot directly through sp. */
#define SHA512_GET(lo, hi, slot) \
    ".if " #slot "\n\t" \
    "ldr " #lo ", [sp, #(" #slot ")]\n\t" \
    "ldr " #hi ", [sp, #(" #slot "+4)]\n\t" \
    ".else\n\t" \
    "ldmia sp, {" #lo "," #hi "}\n\t" \
    ".endif\n\t"
#define SHA512_PAIR(op, slot, x, xh, y, yh) \
    ".if " #slot "\n\t" \
    "add r2, sp, #" #slot "\n\t" \
    #op " r2, {" #x "," #xh "," #y "," #yh "}\n\t" \
    ".else\n\t" \
    #op " sp, {" #x "," #xh "," #y "," #yh "}\n\t" \
    ".endif\n\t"

/* Each of four slots holds a pair of 64-bit values. Spill b,f to
 * a free slot so c,g and d,h survive until used. The next round sees
 * that saved pair as c,g. The other free slot costs no extra stack
 * space since expansion uses both free slots for a,b,e,f. */
#define SHA512_STEP(a, ah, b, bh, e, eh, f, fh, slot, c, d) \
    "ldmia lr!, {r0,r1}\n\t" \
    "ldmia r12!, {r2,r3}\n\t" \
    SHA512_ACCUMULATE \
    SHA512_PAIR(stmia, slot, b, bh, f, fh) \
    SHA512_GET(r2, r3, c+8) \
    "and " #f ", " #e ", " #f "\n\t" \
    "and " #fh ", " #eh ", " #fh "\n\t" \
    "bic r2, r2, " #e "\n\t" \
    "bic r3, r3, " #eh "\n\t" \
    "orr r2, r2, " #f "\n\t" \
    "orr r3, r3, " #fh "\n\t" \
    SHA512_ACCUMULATE \
    SHA512_BIG_SIGMA(e,eh,14, e,eh,18, eh,e,9, f) \
    SHA512_ACCUMULATE \
    SHA512_PAIR(ldmia, d, r2, r3, f, fh) \
    "adds r0, r0, " #f "\n\t" \
    "adc r1, r1, " #fh "\n\t" \
    "adds " #f ", r2, r0\n\t" \
    "adc " #fh ", r3, r1\n\t" \
    SHA512_GET(r2, r3, c) \
    /* Maj = a ^ ((a ^ b) & (a ^ c)). */ \
    "eor " #b ", " #b ", " #a "\n\t" \
    "eor " #bh ", " #bh ", " #ah "\n\t" \
    "eor r2, r2, " #a "\n\t" \
    "eor r3, r3, " #ah "\n\t" \
    "and " #b ", " #b ", r2\n\t" \
    "and " #bh ", " #bh ", r3\n\t" \
    "eor " #b ", " #b ", " #a "\n\t" \
    "eor " #bh ", " #bh ", " #ah "\n\t" \
    "adds r0, r0, " #b "\n\t" \
    "adc r1, r1, " #bh "\n\t" \
    SHA512_BIG_SIGMA(a,ah,28, ah,a,2, ah,a,7, b) \
    "adds " #b ", r0, r2\n\t" \
    "adc " #bh ", r1, r3\n\t"

#define SHA512_FEED(x, xh, y, yh) \
    "ldmia r12, {r0-r3}\n\t" \
    "adds r0, r0, " #x "\n\t" \
    "adc r1, r1, " #xh "\n\t" \
    "adds r2, r2, " #y "\n\t" \
    "adc r3, r3, " #yh "\n\t" \
    "stmia r12!, {r0-r3}\n\t"

/* The 192-byte frame holds the four state slots, then the 16-word
 * schedule at offset 64. Saved arguments start at offset 192.
 * Only the caller's block pointer can be unaligned. */
__attribute__((naked, noinline))
static void Sha512BlocksArm(u64 state[8], const volatile u8 *blockP,
                            u32 blockCount, const u64 *constants)
{
    __asm__ volatile(
        "push {r0-r12, lr}\n\t"
        "sub sp, sp, #192\n\t"
        "1:\n\t"
        "add r2, sp, #64\n\t"
        "add r3, r1, #128\n\t"
        "tst r1, #3\n\t"
        "bne 3f\n\t"
        /* Load four big-endian words at once. Reverse each half
         * and swap the low/high destinations before storing. */
        "2:\n\t"
        "ldmia r1!, {r4-r11}\n\t"
        ".macro sha512_reverse hi, lo\n\t"
        "eor r0, \\hi, \\hi, ror #16\n\t"
        "eor r12, \\lo, \\lo, ror #16\n\t"
        "bic r0, r0, #0x00ff0000\n\t"
        "bic r12, r12, #0x00ff0000\n\t"
        "mov lr, \\hi, ror #8\n\t"
        "mov \\hi, \\lo, ror #8\n\t"
        "eor \\lo, lr, r0, lsr #8\n\t"
        "eor \\hi, \\hi, r12, lsr #8\n\t"
        ".endm\n\t"
        "sha512_reverse r4, r5\n\t"
        "sha512_reverse r6, r7\n\t"
        "sha512_reverse r8, r9\n\t"
        "sha512_reverse r10, r11\n\t"
        ".purgem sha512_reverse\n\t"
        "stmia r2!, {r4-r11}\n\t"
        "cmp r1, r3\n\t"
        "bne 2b\n\t"
        "b 4f\n\t"
        "3:\n\t"
        ".irp reg, r9,r8\n\t"
        "ldrb r5, [r1, #1]\n\t"
        "ldrb r6, [r1, #2]\n\t"
        "ldrb r7, [r1, #3]\n\t"
        "ldrb r4, [r1], #4\n\t"
        "orr r7, r7, r6, lsl #8\n\t"
        "orr r5, r5, r4, lsl #8\n\t"
        "orr \\reg, r7, r5, lsl #16\n\t"
        ".endr\n\t"
        "stmia r2!, {r8,r9}\n\t"
        "cmp r1, r3\n\t"
        "bne 3b\n\t"
        "4:\n\t"
        "str r1, [sp, #196]\n\t"
        "ldr r12, [sp, #192]\n\t"
        /* Keep a,b,e,f in registers. Seed slots 2 and 3 with d,h
         * and c,g so slots 0 and 1 are free at each loop entry. */
        "ldmia r12!, {r4-r7}\n\t"
        "ldmia r12!, {r0-r3}\n\t"
        "ldmia r12!, {r8-r11}\n\t"
        "add lr, sp, #32\n\t"
        "stmia lr!, {r2,r3}\n\t"
        "ldr r2, [r12, #8]\n\t"
        "ldr r3, [r12, #12]\n\t"
        "stmia lr!, {r2,r3}\n\t"
        "ldmia r12, {r2,r3}\n\t"
        "stmia lr, {r0-r3}\n\t"
        "ldr lr, [sp, #204]\n\t"
        /* Each pass consumes 16 words. lr walks all 80 constants. */
        "5:\n\t"
        "add r12, sp, #64\n\t"
        "6:\n\t"
        SHA512_STEP(r4,r5, r6,r7, r8,r9, r10,r11,  0,48,32)
        SHA512_STEP(r6,r7, r4,r5, r10,r11, r8,r9, 16, 0,48)
        SHA512_STEP(r4,r5, r6,r7, r8,r9, r10,r11, 32,16, 0)
        SHA512_STEP(r6,r7, r4,r5, r10,r11, r8,r9, 48,32,16)
        "add r0, sp, #192\n\t"
        "cmp r12, r0\n\t"
        "bne 6b\n\t"
        "ldr r0, [sp, #204]\n\t"
        "sub r1, lr, #640\n\t"
        "cmp r1, r0\n\t"
        "beq 8f\n\t"
        /* Both readers start at indices congruent to 1 modulo 4.
         * Only the third word of a group can wrap a read cursor. */
        "stmia sp, {r4-r11}\n\t"
        "add r12, sp, #64\n\t"
        "ldmia r12, {r4,r5}\n\t"
        "add r10, r12, #112\n\t"
        "ldmia r10, {r6-r9}\n\t"
        "add r10, r12, #72\n\t"
        "add r11, r12, #8\n\t"
        "7:\n\t"
        SHA512_NEXT(r6, r7)
        SHA512_NEXT(r8, r9)
        SHA512_NEXT(r6, r7)
        "add r2, sp, #192\n\t"
        "cmp r10, r2\n\t"
        "subeq r10, r10, #128\n\t"
        "cmp r11, r2\n\t"
        "subeq r11, r11, #128\n\t"
        SHA512_NEXT(r8, r9)
        "add r2, sp, #192\n\t"
        "cmp r12, r2\n\t"
        "bne 7b\n\t"
        "ldmia sp, {r4-r11}\n\t"
        "b 5b\n\t"
        "8:\n\t"
        "ldr r12, [sp, #192]\n\t"
        SHA512_FEED(r4,r5, r6,r7)
        SHA512_GET(r4, r5, 48)
        SHA512_GET(r6, r7, 32)
        SHA512_FEED(r4,r5, r6,r7)
        SHA512_FEED(r8,r9, r10,r11)
        SHA512_GET(r4, r5, 56)
        SHA512_GET(r6, r7, 40)
        SHA512_FEED(r4,r5, r6,r7)
        "ldr r0, [sp, #200]\n\t"
        "ldr r1, [sp, #196]\n\t"
        "subs r0, r0, #1\n\t"
        "str r0, [sp, #200]\n\t"
        "bne 1b\n\t"
        /* Erase the working state and schedule before restoring registers. */
        "mov r0, #0\n\t"
        "mov r1, #0\n\t"
        "mov r2, #0\n\t"
        "mov r3, #0\n\t"
        ".rept 12\n\t"
        "stmia sp!, {r0-r3}\n\t"
        ".endr\n\t"
        "pop {r0-r12, lr}\n\t"
        "bx lr\n\t"
    );
}

#undef SHA512_FEED
#undef SHA512_STEP
#undef SHA512_PAIR
#undef SHA512_GET
#undef SHA512_NEXT
#undef SHA512_SMALL_SIGMA1
#undef SHA512_BIG_SIGMA
#undef SHA512_ACCUMULATE
#undef SHA512_XOR_ROR
#undef SHA512_XOR_SHR
#undef SHA512_ROR
