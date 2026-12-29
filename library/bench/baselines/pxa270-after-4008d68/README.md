# Second PXA270 series after PalmTLS 0.1.17

The baseline is [the previous series](../pxa270-after-0.1.17/) at
`4008d68`. [Image hashes and package sizes](images.csv) cover the
baseline and each successive build. Each instruction comparison uses
the immediately preceding build with the same Apple Clang 21 ARMv4T
configuration. Unicorn 2.1.4 counts ARM instructions including dispatch.
These counts do not measure cycles or elapsed time on a physical device.

To reproduce, run from the project root with the Palm toolchain,
Node and the Python ARM test environment on PATH. Run `make check`
and `make -C library test-arm` at each revision and save the contents
of `library/build/palm` in separate directories. Set `a` and `b` to the
previous and current directories, respectively.

```sh
base=library/bench/baselines
study=$base/pxa270-after-4008d68
before=$a/armc0001.bin
after=$b/armc0001.bin
```

## 1. Trust-anchor dates

Read the common year-through-seconds suffix directly and parse the
century separately for GeneralizedTime. Both validity endpoints still
check every digit and the same ranges before accepting a date. The
oracle adds 78 invalid windows on both the import and cache paths.

[Linked decoder measurements](trust.csv) show that for 32 cached
anchors the native date walk fell from 10,980 to 8,676 instructions
(21.0%) on PXA270. Importing the same number of roots fell from
285,222 to 282,918 native instructions (0.8%). Guest counts held
steady. The image grew by 216 bytes.

Use the 32-root P-256 fixture from the earlier trust study or generate
a new one. Use Python 3.12 for the fixture and the ARM test environment
for the counter. Keep the fixture directory private.

```sh
python3.12 "$base/2026-12-11-arm-pem/trust.py" "$work/trust" prepare "$a/PalmTLSArm.prc"
python3 -B "$study/count-trust.py" "$a" "$b" "$(command -v m68k-none-elf-nm)" \
    "$work/trust/fixture/trust.pem"
```
