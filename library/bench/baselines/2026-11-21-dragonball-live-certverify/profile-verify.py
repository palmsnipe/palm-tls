#!/usr/bin/env python3
"""Count instructions in a full-width double-scalar verification in the linked 68K ELF."""
import argparse
from bisect import bisect_right
from collections import Counter
import csv
import hashlib
from pathlib import Path
import subprocess
import sys

from unicorn import UC_HOOK_CODE, m68k_const

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from crypto_oracle_test import G, N, add, multiply
from p256_verify_68k_test import Verifier


def scalar(label):
    return int.from_bytes(hashlib.sha256(label.encode()).digest(), 'big') % N


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--warm', action='store_true',
                        help='verify a different signature with this peer before tracing')
    parser.add_argument('--peer-table', action='store_true',
                        help='count only the public peer-table preparation or lookup')
    args = parser.parse_args()
    peer = multiply(scalar('PalmTLS public test point'), G)
    u1 = scalar('PalmTLS verifier u1')
    u2 = scalar('PalmTLS verifier u2')
    r = add(multiply(u1, G), multiply(u2, peer))[0] % N
    verifier = Verifier(args.elf, args.nm)
    if args.warm:
        first_u1 = scalar('PalmTLS verification warm-up u1')
        first_u2 = scalar('PalmTLS verification warm-up u2')
        first_r = add(multiply(first_u1, G), multiply(first_u2, peer))[0] % N
        verifier.verify(first_u1, peer, first_u2, first_r, True)
        verifier.cpu.ctl_flush_tb()
    counts = Counter()
    recording = not args.peer_table
    if args.peer_table:
        enter = verifier.symbols['PalmTlsSignatureProfileEnter']
        leave = verifier.symbols['PalmTlsSignatureProfileLeave']

    def count(cpu, pc, size, data):
        nonlocal recording
        if args.peer_table and pc == enter:
            sp = cpu.reg_read(m68k_const.UC_M68K_REG_A7)
            # The -mshort ABI passes the 16-bit phase just past the return PC.
            phase = int.from_bytes(cpu.mem_read(sp + 4, 2), 'big')
            recording = phase == 2  # palmTlsSignaturePeerTable
        elif args.peer_table and pc == leave:
            recording = False
        if recording:
            counts[pc] += 1

    verifier.cpu.hook_add(UC_HOOK_CODE, count)
    verifier.verify(u1, peer, u2, r, True)
    if not counts:
        raise RuntimeError('no verifier instructions recorded')

    labels = {}
    symbols = subprocess.check_output([str(args.nm), '-n', str(args.elf)], text=True)
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1] in ('t', 'T'):
            labels[int(fields[0], 16)] = fields[2]
    starts = sorted(labels)
    groups = Counter()
    for pc, instructions in counts.items():
        index = bisect_right(starts, pc) - 1
        assert index >= 0
        groups[labels[starts[index]]] += instructions

    total = sum(groups.values())
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('symbol', 'exclusive_instructions', 'percent'))
    for name, instructions in groups.most_common():
        writer.writerow((name, instructions, f'{100 * instructions / total:.2f}'))


if __name__ == '__main__':
    main()
