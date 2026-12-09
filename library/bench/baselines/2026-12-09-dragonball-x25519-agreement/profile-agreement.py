#!/usr/bin/env python3
"""Profile linked 68000 X25519 agreement and fixed-base calls under Unicorn.

Pass the baseline ELF, candidate ELF and m68k-none-elf-nm. Counts include
all instructions from entry through RTS, with no RNG or Palm OS wrapper.
As in profile-ladder.py, each ECDHE phase includes ProfileEnter and ends
before ProfileLeave. Inversion includes its callees and is part of map for
agreement. Stack depths are relative to the SP at the public entry point.
"""
import argparse
from bisect import bisect_right
from collections import Counter
import csv
from hashlib import sha256
from pathlib import Path
import runpy

import unicorn as uc
from unicorn.m68k_const import UC_M68K_REG_A7

BASELINES = Path(__file__).resolve().parents[1]
KEYGEN = runpy.run_path(str(BASELINES / '2026-12-09-dragonball-x25519-keygen/profile-keygen.py'))
RFC = KEYGEN['RFC']
P = RFC['P']


def agree(machine, scalar, peer, scale, mask, expected, trace=False):
    args = tuple(machine.SCALAR + 256 * i for i in range(5))
    inputs = (scalar, peer, scale, mask)
    guard = b'Guard!'
    for addr, value in zip(args, (b'\xa5' * 32, *inputs)):
        machine.cpu.mem_write(addr - len(guard), guard + value + guard)
    status, result = machine.invoke('PalmTlsX25519Agree', args, trace)
    accepted = status & 255  # 68000 C bool in D0.b
    assert accepted == any(expected), (scalar.hex(), peer.hex(), accepted)
    for addr, value in zip(args, (expected, *inputs)):
        block = machine.cpu.mem_read(addr - len(guard), 32 + 2 * len(guard))
        assert block == guard + value + guard, (scalar.hex(), peer.hex(), hex(addr))
    return result, accepted


def check_agreement(machine):
    fixtures = list(RFC['AGREEMENT_VECTORS'])
    for scalar, peer, expected in fixtures:
        assert RFC['reference'](scalar, peer) == expected
    scalars = [bytes(32), b'\xff' * 32, b'\x55' * 32, b'\xaa' * 32]
    scalars.extend(sha256(f'X25519 agreement {i}'.encode()).digest() for i in range(28))
    for scalar in scalars:
        peer = sha256(b'peer ' + scalar).digest()
        fixtures.append((scalar, peer, RFC['reference'](scalar, peer)))
    # RFC 7748 masks bit 255 and reduces noncanonical u coordinates mod p.
    for value in (0, 1, P - 1, *range(P, P + 19)):
        expected = RFC['reference'](RFC['ALICE'], (value % P).to_bytes(32, 'little'))
        assert any(expected) == (value % P not in (0, 1, P - 1))
        for high in (0, 1 << 255):
            fixtures.append((RFC['ALICE'], (value | high).to_bytes(32, 'little'), expected))

    digest = sha256()
    rejected = 0
    for scalar, peer, expected in fixtures:
        seed = sha256(b'scale ' + scalar + peer).digest()
        random = int.from_bytes(seed, 'little') % (P - 1) + 1
        for scale, mask in ((1, bytes(32)), (P - 1, b'\xff' * 32), (random, sha256(seed).digest())):
            _, accepted = agree(machine, scalar, peer, scale.to_bytes(32, 'little'), mask, expected)
            rejected += 1 - accepted
            digest.update(bytes([accepted]) + machine.cpu.mem_read(machine.SCALAR, 32))

    # With the peer fixed, vary the private scalar, swap mask and scale
    # independently. Compare the ordered PCs and every data address/size.
    traces = []
    peer = RFC['BOB_PUBLIC']
    for scalar, scale, mask in ((RFC['ALICE'], 1, bytes(32)), (RFC['BOB'], 1, bytes(32)),
                                (RFC['ALICE'], 1, b'\xff' * 32), (RFC['ALICE'], P - 1, bytes(32))):
        expected = RFC['reference'](scalar, peer)
        result, _ = agree(machine, scalar, peer, scale.to_bytes(32, 'little'), mask, expected, True)
        traces.append(result)
    assert len(set(traces)) == 1 and traces[0][1] > 0, traces
    return len(fixtures) * 3, rejected, digest.hexdigest(), len(traces), traces[0]


def profile(elf, nm, build, operation):
    machine = KEYGEN['M68k'](elf, nm)
    cpu = machine.cpu
    labels, _ = KEYGEN['symbols'](elf, nm)
    enter = machine.symbols['PalmTlsEcdheProfileEnter']
    leave = machine.symbols['PalmTlsEcdheProfileLeave']
    invert = machine.symbols['FieldInvert']
    phases = {'other': Counter(), 'ladder': Counter(), 'map': Counter()}
    phase = 'other'
    instructions = reserved = touched = 0
    invert_start = invert_return = inversion = 0

    def instruction(cpu, pc, width, data):
        nonlocal instructions, reserved, phase, invert_start, invert_return, inversion
        sp = cpu.reg_read(UC_M68K_REG_A7)
        reserved = max(reserved, machine.STACK - sp)
        if pc == enter:
            assert phase == 'other'
            phase = {3: 'ladder', 4: 'map'}[int.from_bytes(cpu.mem_read(sp + 4, 2), 'big')]
        elif pc == leave:
            assert phase != 'other'
            phase = 'other'
        elif pc == invert:
            assert not invert_return and not inversion
            invert_start = instructions
            invert_return = int.from_bytes(cpu.mem_read(sp, 4), 'big')
        elif pc == invert_return:
            inversion = instructions - invert_start
            invert_return = 0
        phases[phase][pc] += 1
        instructions += 1

    def stack(cpu, access, addr, width, value, data):
        nonlocal touched
        touched = max(touched, machine.STACK - addr)

    hooks = [cpu.hook_add(uc.UC_HOOK_CODE, instruction),
             cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, stack,
                          begin=machine.STACK - 65536, end=machine.STACK - 1)]
    try:
        if operation == 'agreement':
            agree(machine, RFC['ALICE'], RFC['BOB_PUBLIC'], bytes(range(32)),
                  bytes(reversed(range(32))), RFC['SHARED'])
        else:
            KEYGEN['call'](machine, RFC['ALICE'], bytes(range(32)), RFC['ALICE_PUBLIC'])
    finally:
        for hook in hooks:
            cpu.hook_del(hook)
        cpu.ctl_flush_tb()

    ladder = sum(phases['ladder'].values())
    mapping = sum(phases['map'].values())
    assert phase == 'other' and inversion > 0 and 0 < touched <= reserved < 65536
    if operation == 'agreement':
        assert ladder > 0 and mapping > inversion
    else:
        assert ladder == mapping == 0
    print(f'{build} {operation}: {instructions:,} instructions, {ladder:,} ladder, '
          f'{mapping:,} map, {inversion:,} inversion, {reserved}/{touched} stack', flush=True)

    # Attribute assembly labels without ELF size up to the next text symbol.
    starts = sorted(labels)
    totals, multiplies = Counter(), Counter()
    by_phase = {}
    for name, counts in phases.items():
        by_phase[name] = Counter()
        for pc, count in counts.items():
            index = bisect_right(starts, pc) - 1
            assert index >= 0
            entry = starts[index]
            totals[entry] += count
            by_phase[name][entry] += count
            opcode = int.from_bytes(cpu.mem_read(pc, 2), 'big')
            if opcode & 0xf0c0 == 0xc0c0:  # 68000 MULU.W and MULS.W
                multiplies[entry] += count
    rows = [dict(build=build, operation=operation, symbol=labels[entry],
                 entry_visits=sum(counts[entry] for counts in phases.values()),
                 exclusive_instructions=n, percent=f'{100*n/instructions:.2f}',
                 word_multiplies=multiplies[entry], ladder_visits=phases['ladder'][entry],
                 ladder_instructions=by_phase['ladder'][entry], map_visits=phases['map'][entry],
                 map_instructions=by_phase['map'][entry]) for entry, n in totals.most_common()]

    if operation == 'agreement':
        cases, rejected, digest, traces, result = check_agreement(machine)
    else:
        cases, digest, traces, result = KEYGEN['check'](machine)
        rejected = 0
    length, accesses, trace = result
    assert length == instructions == sum(totals.values())
    summary = dict(build=build, operation=operation, instructions=instructions, data_accesses=accesses,
                   stack_reserved=reserved, stack_touched=touched, word_multiplies=sum(multiplies.values()),
                   ladder_instructions=ladder, map_instructions=mapping, inversion_instructions=inversion,
                   oracle_cases=cases, rejected_cases=rejected, matching_traces=traces, trace_sha256=trace,
                   outputs_sha256=digest, elf_sha256=sha256(elf.read_bytes()).hexdigest())
    return summary, rows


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
    for operation in ('agreement', 'keygen'):
        for build, elf in (('baseline', args.baseline), ('candidate', args.candidate)):
            summary, rows = profile(elf, args.nm, build, operation)
            summaries.append(summary)
            symbols.extend(rows)
        assert summaries[-2]['outputs_sha256'] == summaries[-1]['outputs_sha256']
    args.output.mkdir(parents=True, exist_ok=True)
    for name, records in (('summary', summaries), ('symbols', symbols)):
        with (args.output / f'profile-{name}.csv').open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=records[0].keys(), lineterminator='\n')
            writer.writeheader()
            writer.writerows(records)


if __name__ == '__main__':
    main()
