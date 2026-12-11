#!/usr/bin/env python3
"""Count instructions and live heap requests during linked ECDSA verification."""
import argparse
import csv
import hashlib
from pathlib import Path
import runpy
import sys

from unicorn import UC_HOOK_CODE

oracle = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                            '2026-11-20-dragonball-ecdsa/p256-verify-oracle.py'))
N, mul = oracle['N'], oracle['mul']


class Profile(oracle['Engine']):
    def __init__(self, elf, nm):
        super().__init__(elf, nm)
        self.sizes = {}
        self.measuring = False
        self.point = self.symbols['PalmTlsP256Verify']

    def alloc(self, *args):
        self.sizes[self.top] = self.arg()
        super().alloc(*args)
        if self.measuring:
            self.peak = max(self.peak, sum(self.sizes.values()))
            self.requests += 1

    def free(self, *args):
        pointer = self.arg()
        if pointer:
            del self.sizes[pointer]
        super().free(*args)

    def call(self, symbol, *args):
        if symbol != 'wc_ecc_verify_hash':
            return super().call(symbol, *args)
        self.requests = self.instructions = self.before_point = 0
        self.measuring = True
        self.peak = sum(self.sizes.values())

        def count(cpu, pc, size, data):
            if pc == self.point:
                self.before_point = self.instructions
            self.instructions += 1

        self.cpu.ctl_flush_tb()
        hook = self.cpu.hook_add(UC_HOOK_CODE, count)
        try:
            return super().call(symbol, *args)
        finally:
            self.measuring = False
            self.cpu.hook_del(hook)
            self.cpu.ctl_flush_tb()


def scalar(label):
    return int.from_bytes(hashlib.sha256(label.encode()).digest(), 'big') % (N - 1) + 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('engine', 'build', 'signer_table', 'total_instructions',
                     'instructions_before_point_verifier', 'heap_requests',
                     'peak_live_requested_bytes', 'elf_sha256'))
    private = scalar('signer')
    for protocol, name in [('TLS1.2', 'library.elf'), ('TLS1.3', 'library-tls13.elf')]:
        for build in ('baseline', 'candidate'):
            elf = getattr(args, build) / name
            engine = Profile(elf, args.nm)
            for state in ('cold', 'warm'):
                e = scalar('message ' + state)
                k = scalar('nonce ' + state)
                r = mul(k)[0] % N
                s = (e + private*r) * pow(k, -1, N) % N
                engine.verify(mul(private), e, r, s, True)
                assert engine.before_point and not engine.sizes
                writer.writerow((protocol, build, state, engine.instructions,
                                 engine.before_point, engine.requests, engine.peak,
                                 hashlib.sha256(elf.read_bytes()).hexdigest()))


if __name__ == '__main__':
    main()
