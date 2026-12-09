#!/usr/bin/env python3
"""Measure linked 68000 P-256 verification with and without a cached peer.

Uses the full-width profile-verify.py fixture. Counts start at PalmTlsP256Verify
after the caller has computed both public scalars. Each phase includes the
ProfileEnter call from its entry and ends just before ProfileLeave. Stack
depths in every phase are relative to the verifier entry SP. These are
instruction counts for public inputs, not cycle or elapsed-time estimates.
"""
import argparse
from bisect import bisect_right
from collections import Counter
import csv
from hashlib import sha256
from pathlib import Path
import runpy
import subprocess

import unicorn as uc
from unicorn.m68k_const import UC_M68K_REG_A7

BASELINES = Path(__file__).resolve().parents[1]
OLD = runpy.run_path(str(BASELINES / '2026-11-21-dragonball-live-certverify/profile-verify.py'))
PHASES = ('other', 'validate', 'peer_table', 'recode', 'double', 'add', 'compare')


def fixture(warmup):
    scalar, multiply, g = OLD['scalar'], OLD['multiply'], OLD['G']
    peer = multiply(scalar('PalmTLS public test point'), g)
    label = 'PalmTLS verification warm-up' if warmup else 'PalmTLS verifier'
    left, right = scalar(label + ' u1'), scalar(label + ' u2')
    r = OLD['add'](multiply(left, g), multiply(right, peer))[0] % OLD['N']
    return left, peer, right, r, True


def measure(elf, nm, build, cache):
    verifier = OLD['Verifier'](elf, nm)
    cpu = verifier.cpu
    if cache == 'warm':
        verifier.verify(*fixture(True))  # Different signature, same peer.
        cpu.ctl_flush_tb()
    enter = verifier.symbols['PalmTlsSignatureProfileEnter']
    leave = verifier.symbols['PalmTlsSignatureProfileLeave']
    counts = {name: Counter() for name in PHASES}
    entries, reserved, touched, accesses = Counter(), Counter(), Counter(), Counter()
    phase = 'other'

    def instruction(cpu, pc, size, data):
        nonlocal phase
        sp = cpu.reg_read(UC_M68K_REG_A7)
        if pc == enter:
            assert phase == 'other'
            phase = PHASES[int.from_bytes(cpu.mem_read(sp + 4, 2), 'big')]
            entries[phase] += 1
        elif pc == leave:
            assert phase != 'other'
            phase = 'other'
        counts[phase][pc] += 1
        reserved[phase] = max(reserved[phase], verifier.STACK - sp)

    def memory(cpu, access, address, width, value, data):
        accesses[phase] += 1
        if verifier.STACK - 65536 <= address < verifier.STACK:
            touched[phase] = max(touched[phase], verifier.STACK - address)

    cpu.hook_add(uc.UC_HOOK_CODE, instruction)
    cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, memory)
    verifier.verify(*fixture(False))
    assert phase == 'other' and entries['peer_table'] == 1
    assert 0 < max(touched.values()) <= max(reserved.values()) < 65536

    # The next text label bounds libc routines that have no ELF symbol size.
    labels = {}
    for line in subprocess.check_output([str(nm), '-n', str(elf)], text=True).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ('t', 'T'):
            labels[int(parts[0], 16)] = parts[2]
    starts = sorted(labels)
    counts['full'] = sum(counts.values(), Counter())
    reserved['full'] = max(reserved.values())
    touched['full'] = max(touched.values())
    accesses['full'] = sum(accesses.values())
    entries['full'] = 1
    full = sum(counts['full'].values())
    digest = sha256(elf.read_bytes()).hexdigest()
    summaries, symbols = [], []
    for scope in ('full', *PHASES):
        histogram, visits, muls = Counter(), Counter(), Counter()
        for pc, count in counts[scope].items():
            index = bisect_right(starts, pc) - 1
            assert index >= 0
            entry = starts[index]
            name = labels[entry]
            histogram[name] += count
            if pc == entry:
                visits[name] += count
            opcode = int.from_bytes(cpu.mem_read(pc, 2), 'big')
            if opcode & 0xf0c0 == 0xc0c0:  # MULU.W and MULS.W
                muls[name] += count
        total = sum(histogram.values())
        summaries.append(dict(build=build, cache=cache, scope=scope, calls=entries[scope],
                              instructions=total, percent_of_full=f'{100*total/full:.2f}',
                              data_accesses=accesses[scope], stack_reserved=reserved[scope],
                              stack_touched=touched[scope], word_multiplies=sum(muls.values()),
                              field_multiplies=visits['FeMultiplyPublic'], field_squares=visits['FeSquarePublic'],
                              field_inversions=visits['FeInversePublic'], elf_sha256=digest))
        if scope in ('full', 'peer_table'):
            print(f'{build} {cache} {scope}: {total:,} instructions and '
                  f'{reserved[scope]}/{touched[scope]} bytes reserved/touched', flush=True)
            for name, count in histogram.most_common():
                symbols.append(dict(build=build, cache=cache, scope=scope, symbol=name,
                                    entry_visits=visits[name], exclusive_instructions=count,
                                    percent_of_scope=f'{100*count/total:.2f}', word_multiplies=muls[name]))
    return summaries, symbols


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--output', type=Path, default=Path.cwd())
    args = parser.parse_args()
    if not __debug__:
        parser.error('assertions must be enabled')
    summaries, symbols = [], []
    for build, elf in (('baseline', args.baseline), ('candidate', args.candidate)):
        for cache in ('first', 'warm'):
            summary, rows = measure(elf, args.nm, build, cache)
            summaries.extend(summary)
            symbols.extend(rows)
    args.output.mkdir(parents=True, exist_ok=True)
    for name, records in (('summary', summaries), ('symbols', symbols)):
        with (args.output / f'profile-{name}.csv').open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=records[0].keys(), lineterminator='\n')
            writer.writeheader()
            writer.writerows(records)


if __name__ == '__main__':
    main()
