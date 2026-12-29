# PXA270 optimizations after PalmTLS 0.1.17

[Builds and PRC sizes](images.csv) start at a local build of v0.1.17.
Each round compares against its immediate parent using the same Apple
Clang 21 ARMv4T configuration. The CPU counters use Unicorn 2.1.4 to
measure executed ARM instructions including dispatch. These counts
do not measure hardware cycles or full connection latency.

To reproduce from the repository root, put the Palm toolchain, Node
and the ARM test Python environment on PATH. Run `make check` and
`make -C library test-arm` at each revision. Save the contents of
`library/build/palm` in a separate directory per build. Set `a` and
`b` to the previous and current directories for each comparison.

```sh
base=library/bench/baselines
before=$a/armc0001.bin
after=$b/armc0001.bin
```

## 1. AES-GCM key preparation

Expanding four words at a time moves key schedule decisions out of
the per-word loop. [AES-GCM counts](aes.csv) show that on PXA270
an aligned AES-128 preparation fell from 2,964 to 2,593 instructions
(12.5%) and AES-256 fell from 3,622 to 3,056 (15.6%). A 37-byte
record using an existing schedule took the same number of instructions.
The image shrank by 40 bytes and measured stack usage was unchanged.

```sh
python3 "$base/2026-12-14-arm/count-gcm.py" "$before" "$after"
```
