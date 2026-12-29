# PXA270 and 68K handshake measurements after 0.1.19

[Round medians](handshakes.csv) · [Guest samples](samples.csv) ·
[ARM instruction counts](arm-instructions.csv) · [68000 instruction counts](68k-instructions.csv)

## Did the warm TLS 1.3 handshake regress?

The [earlier comparison](../2026-12-29-tx-certificates/) showed a warm full
median of 90 ms for 0.1.19 and 100 ms for 372f690. That difference was one
Palm tick. Repeating the same RSA chain with the same TX session at a
100 MIPS limit gave 70 ms for both across ten samples each. The certificate
phase took 22 ticks in total in each set of ten. Warm full handshakes
reuse a context and perform a new key exchange without a ticket.

The 100 MIPS limit is a ceiling. Cloudpilot adjusts its speed to available
host throughput. The individual development runs varied substantially,
including unrelated phases. To reduce this effect, a second comparison
used a 40 MIPS ceiling and ran the three builds in forward then reverse
order. Each cell is the median of ten samples in milliseconds.

| Full ARM build | Cold | Warm | Resumed |
| --- | ---: | ---: | ---: |
| 0.1.19 | 320 | 170 | 85 |
| 372f690 before these rounds | 320 | 170 | 90 |
| 9986527 after ten ARM rounds | 320 | 170 | 85 |

The one-tick warm slowdown did not reproduce consistently. Component savings
below the 10 ms clock resolution do not establish a whole-handshake speedup.
These timings exclude engine load. The release comparison uses an external
timer, disabled profiling and a separate eight-root workload.

## Changes in benchmark order

1. Reuse the result of a successful anchor date walk only at the same positive UTC second. Every open still samples the clock.
2. Share the active and configured hostname, saving 256 bytes per slot.
3. Copy buffered five-byte TLS headers directly, removing one Palm OS trap per complete header.
4. Store aligned 32-bit fields in ARM request descriptors directly.
5. Encode 16-bit P-256 digits into the request without a separate clearing trap.
6. Reuse UTC calendar conversion for the identical second. Retain fresh timezone and daylight-saving reads.
7. Decode public certificate dates with a digit table. Eight anchor pairs took 2,319 then 1,999 ARM instruction slots.
8. Batch aligned SHA-256 state transfers. One aligned block dropped from 2,065 to 2,012 slots. Unaligned state rose from 2,133 to 2,141.
9. Read fixed P-256 coordinate tables four words at a time while scanning every row.
10. Keep P-256 coordinate negation in registers. Together the last two changes cut key generation from 292,593 to 285,256 slots and shared-secret work from 964,166 to 957,917.
11. Batch 68K product recombination with MOVEM.
12. Reduce loads and stores for 68K quarter differences.
13. Fold carry and borrow masks directly into X25519 addition and subtraction.
14. Combine sign correction with the low product.
15. Specialize recombination for squares and reuse the caller's stack frame.

The ARM image grew from 60,740 to 61,692 bytes. The linked 68000 X25519
multiply fell from 1,687 to 1,608 instructions and square from 1,173 to
1,100. The m515 at 16× measured 360 ms cold and 190 ms warm both before
and after the five rounds. The entire handshake includes networking,
wolfSSL and other arithmetic.

At the stock m515 clock (`--dragonball-overclock 1`), the median of five
cold handshakes went from 5,830 ms in 0.1.19 to 5,740 ms in 9f42b80. The
warm median went from 3,100 to 3,030 ms. Both runs used the same server
and trust fixture. The server confirmed ten full TLS 1.3 connections and
one TLS 1.2 connection per build.

## Reproduction

Use the [handshake runner](../../README.md) with fresh session copies and a
single fixture per device. The TX used `--anchors 1 --rsa-chain 4096` and
a P-256 server with an RSA-2048 intermediate. All timed TX connections used
TLS 1.3 with ChaCha20-Poly1305. The m515 used eight P-256 roots, X25519 and
AES-128-GCM. Its development runs used `--dragonball-overclock 16`. Each run
checked the independent server log, including TLS 1.2 controls. All timings
are from emulators. No physical device timing is implied.

To compare the ARM kernels, save `library/build/palm/armc0001.bin` after
each build. The file names b06 through b10 identify the round. Run
`python3 library/bench/arm-handshake-cost.py --cpu pxa270 b06.bin b07.bin b08.bin b09.bin b10.bin`
in the ARM test environment. Conditional instruction slots count even when
skipped. On 68K, save `library/build/bench/key-exchange.elf` from
`make -C library/bench key-exchange` at each revision and compare with
`python3 library/tests/x25519_field_68k_test.py current.elf "$(command -v m68k-none-elf-nm)" --baseline previous.elf`.
These instruction counts do not model memory wait states or processor cycles.
