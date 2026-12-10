#!/usr/bin/env python3
"""Measure P-256 entry-relative stack use in a linked Palm 68K engine."""
import argparse
import csv
import random
import sys
from pathlib import Path

import unicorn as uc
from unicorn.m68k_const import UC_M68K_REG_A7

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('elf', type=Path)
p.add_argument('nm', type=Path)
p.add_argument('--repo', type=Path, default=Path.cwd())
p.add_argument('--build', required=True)
args = p.parse_args()
sys.path.insert(0, str(args.repo / 'library/tests'))
from p256_fixed_68k_test import G, N, P, M68k, multiply
from p256_variable_68k_test import Agreement

rng = random.Random(68256)
scalar, blind = rng.randrange(1, N), rng.randrange(1, P)
peer = multiply(rng.randrange(1, N), G)
writer = csv.writer(sys.stdout, lineterminator='\n')
writer.writerow(['build', 'function', 'instructions', 'stack_reserved_bytes', 'stack_touched_bytes'])
def profile(symbol, harness):
    machine = harness(args.elf, args.nm)
    emu = machine.cpu
    entry = machine.STACK
    minimum_sp = lowest_access = entry
    instructions = 0

    def step(cpu, pc, width, _):
        nonlocal minimum_sp, instructions
        minimum_sp = min(minimum_sp, cpu.reg_read(UC_M68K_REG_A7))
        instructions += 1

    def access(cpu, kind, addr, width, value, _):
        nonlocal lowest_access
        lowest_access = min(lowest_access, addr)

    emu.hook_add(uc.UC_HOOK_CODE, step)
    emu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, access,
                 begin=entry - 65536, end=entry - 1)
    if symbol == 'PalmTlsP256MakePublic':
        point, _ = machine.run(scalar, blind)
        assert point == multiply(scalar, G)
    else:
        machine.agree(scalar, peer, blind)  # also checks the output against Python
    assert entry - 65536 < minimum_sp <= lowest_access < entry
    return [args.build, symbol, instructions, entry - minimum_sp, entry - lowest_access]


for symbol, harness in [('PalmTlsP256MakePublic', M68k), ('PalmTlsP256Agree', Agreement)]:
    writer.writerow(profile(symbol, harness))
    sys.stdout.flush()
