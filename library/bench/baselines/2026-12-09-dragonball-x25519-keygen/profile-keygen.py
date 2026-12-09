#!/usr/bin/env python3
"""Profile linked 68000 X25519 key generation under Unicorn, without OS calls.

Run with the old ELF, new ELF, and m68k-none-elf-nm as positional arguments.
Counts are instructions, not cycles. The table span runs from the first to
the last load in each group scan, including intervening instructions. This
covers inlined selectors but excludes their setup, sign handling and cleanup.
Stack depths are relative to the SP at function entry.
"""
import argparse
from bisect import bisect_right
from collections import Counter
import csv
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import subprocess
import sys

import unicorn as uc
from unicorn.m68k_const import UC_M68K_REG_A7

LIBRARY = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(LIBRARY / 'tests'))
from p256_fixed_68k_test import M68k

RFC = runpy.run_path(str(LIBRARY / 'bench/check-x25519-68k.py'))
POINT_BYTES = 3 * 32  # Affine Niels Y+X, Y-X, 2dXY


def call(machine, scalar, scale, expected, trace=False):
    addresses = (machine.SCALAR, machine.SCALAR + 256, machine.SCALAR + 512)
    marker = b'Guard!'
    for address, data in zip(addresses, (b'\xa5' * 32, scalar, scale)):
        machine.cpu.mem_write(address - len(marker), marker + data + marker)
    _, result = machine.invoke('PalmTlsX25519FixedBase', addresses, trace)
    for address, data in zip(addresses, (expected, scalar, scale)):
        block = machine.cpu.mem_read(address - len(marker), 32 + 2 * len(marker))
        assert block == marker + data + marker, (scalar.hex(), scale.hex(), hex(address))
    return result


def check(machine):
    # Check multiple projective scales per scalar against the independent ladder.
    scalars = [RFC['ALICE'], RFC['BOB'], bytes(32), b'\xff' * 32, b'\x55' * 32, b'\xaa' * 32]
    scalars.extend(sha256(f'X25519 check {i}'.encode()).digest() for i in range(26))
    scalars.extend(RFC['comb_scalars']())  # Exercise both signs of every linked table entry.
    traces = []
    outputs = sha256()
    p = RFC['P']
    for i, scalar in enumerate(scalars):
        expected = RFC['reference'](scalar)
        seed = sha256(b'scale ' + scalar).digest()
        for j, scale in enumerate((1, p - 1, int.from_bytes(seed, 'little') % (p - 1) + 1)):
            trace = i < 4 and j == i % 3
            result = call(machine, scalar, scale.to_bytes(32, 'little'), expected, trace)
            if trace:
                traces.append(result)
            outputs.update(machine.cpu.mem_read(machine.SCALAR, 32))
    # M68k hashes ordered PCs and data accesses including type, address and size.
    assert len(set(traces)) == 1 and traces[0][1] > 0, traces
    return len(scalars) * 3, outputs.hexdigest(), len(traces), traces[0]


def check_points(table):
    # Native words are big-endian, limbs least significant first. Check the
    # on-curve relation and Niels coordinates of the actual linked constants.
    p = RFC['P']
    d = -121665 * pow(121666, -1, p) % p
    half = (p + 1) // 2
    for limbs in struct.iter_unpack('>48H', table):
        plus, minus, product = (sum(limbs[start + i] << (16 * i) for i in range(16))
                                for start in (0, 16, 32))
        assert max(plus, minus, product) < p
        x = (plus - minus) * half % p
        y = (plus + minus) * half % p
        assert (y*y - x*x - 1 - d*x*x*y*y) % p == 0
        assert product == 2*d*x*y % p


def symbols(elf, nm):
    lines = subprocess.check_output([str(nm), '-nS', str(elf)], text=True)
    labels = {}
    tables = []
    for line in lines.splitlines():
        parts = line.split()
        if len(parts) in (3, 4) and parts[-2] in ('t', 'T'):
            labels[int(parts[0], 16)] = parts[-1]
        if len(parts) == 4 and parts[-1] == 'kComb':
            tables.append((int(parts[0], 16), int(parts[1], 16)))
    assert len(tables) == 1
    return labels, tables[0]


def profile(elf, nm, groups, build):
    labels, (base, size) = symbols(elf, nm)
    machine = M68k(elf, nm)
    cpu = machine.cpu
    table = cpu.mem_read(base, size)
    assert groups > 0 and size > 0 and size % (groups * POINT_BYTES) == 0
    check_points(table)
    group_size = size // groups
    counts = Counter()
    instructions = reserved = touched = 0
    scanned = reads = span = first = 0
    coverage = bytearray(group_size)
    scans = [0] * groups

    def instruction(cpu, pc, width, data):
        nonlocal instructions, reserved
        instructions += 1
        counts[pc] += 1
        reserved = max(reserved, machine.STACK - cpu.reg_read(UC_M68K_REG_A7))

    def stack_access(cpu, access, address, width, value, data):
        nonlocal touched
        touched = max(touched, machine.STACK - address)

    def table_access(cpu, access, address, width, value, data):
        nonlocal scanned, reads, span, first
        assert access == uc.UC_MEM_READ
        group, offset = divmod(address - base, group_size)
        # Every pass must visit every byte of every point once, in group order.
        assert group == sum(scans) % groups and offset + width <= group_size
        if not scanned:
            first = instructions
        assert not any(coverage[offset:offset + width])
        coverage[offset:offset + width] = b'\x01' * width
        scanned += width
        reads += 1
        if scanned == group_size:
            scans[group] += 1
            span += instructions - first + 1
            coverage[:] = bytes(group_size)
            scanned = 0

    memory = uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE
    hooks = [cpu.hook_add(uc.UC_HOOK_CODE, instruction),
             cpu.hook_add(memory, stack_access, begin=machine.STACK - 65536, end=machine.STACK - 1),
             cpu.hook_add(memory, table_access, begin=base, end=base + size - 1)]
    try:
        call(machine, RFC['ALICE'], bytes(range(32)), RFC['ALICE_PUBLIC'])
    finally:
        for hook in hooks:
            cpu.hook_del(hook)
        cpu.ctl_flush_tb()
    assert scanned == 0 and len(set(scans)) == 1 and scans[0] > 0, scans
    assert 0 < touched <= reserved < 65536
    print(f'{build}: {instructions:,} instructions, {scans} scans, {span:,} in spans, '
          f'{reserved}/{touched} bytes reserved/touched', flush=True)

    # Attribute assembly routines without ELF sizes up to the next text label.
    starts = sorted(labels)
    histogram, muls = Counter(), Counter()
    for pc, count in counts.items():
        index = bisect_right(starts, pc) - 1
        assert index >= 0
        entry = starts[index]
        histogram[entry] += count
        opcode = int.from_bytes(cpu.mem_read(pc, 2), 'big')
        if opcode & 0xf0c0 == 0xc0c0:  # MULU.W and MULS.W on 68000
            muls[entry] += count
    rows = [dict(build=build, symbol=labels[entry], entry_visits=counts[entry],
                 exclusive_instructions=n, percent=f'{100 * n / instructions:.2f}',
                 word_multiplies=muls[entry]) for entry, n in histogram.most_common()]

    cases, digest, trace_count, (length, accesses, trace) = check(machine)
    assert length == instructions and cpu.mem_read(base, size) == table
    summary = dict(build=build, instructions=instructions, data_accesses=accesses,
                   stack_reserved=reserved, stack_touched=touched, word_multiplies=sum(muls.values()),
                   table_bytes=size, groups=groups, points_per_group=group_size // POINT_BYTES,
                   complete_passes=scans[0], group_scans=sum(scans), table_reads=reads,
                   table_bytes_read=size * scans[0], table_span_instructions=span,
                   table_span_percent=f'{100 * span / instructions:.2f}', oracle_cases=cases,
                   matching_traces=trace_count, trace_sha256=trace, outputs_sha256=digest,
                   table_sha256=sha256(table).hexdigest(), elf_sha256=sha256(elf.read_bytes()).hexdigest())
    return summary, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--baseline-groups', type=int, default=1)
    parser.add_argument('--candidate-groups', type=int, default=3)
    parser.add_argument('--output', type=Path, default=Path.cwd())
    args = parser.parse_args()
    if not __debug__:
        parser.error('assertions must be enabled')
    before, old = profile(args.baseline, args.nm, args.baseline_groups, 'baseline')
    after, new = profile(args.candidate, args.nm, args.candidate_groups, 'candidate')
    assert before['outputs_sha256'] == after['outputs_sha256']
    args.output.mkdir(parents=True, exist_ok=True)
    for name, records in (('summary', [before, after]), ('symbols', old + new)):
        with (args.output / f'profile-{name}.csv').open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=records[0].keys(), lineterminator='\n')
            writer.writeheader()
            writer.writerows(records)


if __name__ == '__main__':
    main()
