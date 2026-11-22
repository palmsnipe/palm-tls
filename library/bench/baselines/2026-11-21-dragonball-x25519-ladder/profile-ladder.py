#!/usr/bin/env python3
"""Count executed instructions by symbol during the linked 68000 X25519 ladder."""
import argparse
from bisect import bisect_right
from collections import Counter
import csv
from pathlib import Path
import subprocess
import sys

from unicorn import UC_HOOK_CODE, m68k_const

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from p256_fixed_68k_test import M68k


def ladder_counts(machine, agreement_phase):
    counts = Counter()
    if agreement_phase:
        enter = machine.symbols['PalmTlsEcdheProfileEnter']
        leave = machine.symbols['PalmTlsEcdheProfileLeave']
        active = False

        def count(cpu, pc, size, data):
            nonlocal active
            if pc == enter:
                sp = cpu.reg_read(m68k_const.UC_M68K_REG_A7)
                active = int.from_bytes(cpu.mem_read(sp + 4, 2), 'big') == 3  # palmTlsEcdheMultiply
            elif pc == leave:
                active = False
            if active:
                counts[pc] += 1
    else:
        # Reproduce the original trace from the first per-bit swap to the
        # final swap entry in the 255-full-step ladder.
        swap = machine.symbols['SwapPoints']
        visits = 0

        def count(cpu, pc, size, data):
            nonlocal visits
            if pc == swap:
                visits += 1
            if 2 <= visits < 512:
                counts[pc] += 1

    machine.cpu.hook_add(UC_HOOK_CODE, count)
    output, scalar, peer, scale, mask = (0x101002 + i * 256 for i in range(5))
    machine.cpu.mem_write(scalar, bytes.fromhex(
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'))
    machine.cpu.mem_write(peer, bytes.fromhex(
        'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'))
    machine.cpu.mem_write(scale, bytes(range(32)))
    machine.cpu.mem_write(mask, bytes(range(31, -1, -1)))
    machine.invoke('PalmTlsX25519Agree', (output, scalar, peer, scale, mask), False)
    if not agreement_phase and visits != 512:
        raise ValueError('use --agreement-phase for a ladder with specialized end steps')
    assert counts
    assert machine.cpu.mem_read(output, 32) == bytes.fromhex(
        '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--agreement-phase', action='store_true',
                        help='use the TLS multiply phase boundaries, including ladder setup')
    args = parser.parse_args()
    counts = ladder_counts(M68k(args.elf, args.nm), args.agreement_phase)

    # libc assembly labels can have a zero symbol size. Attribute by address
    # up to the next text symbol, including calls out to libc.
    symbols = subprocess.check_output([str(args.nm), '-n', str(args.elf)], text=True)
    labels = {}
    for line in symbols.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ('t', 'T'):
            labels[int(parts[0], 16)] = parts[2]
    starts = sorted(labels)
    histogram = Counter()
    for pc, n in counts.items():
        index = bisect_right(starts, pc) - 1
        assert index >= 0
        histogram[labels[starts[index]]] += n

    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('symbol', 'exclusive_instructions', 'percent'))
    total = sum(histogram.values())
    for name, n in histogram.most_common():
        writer.writerow((name, n, f'{100*n/total:.2f}'))


if __name__ == '__main__':
    main()
