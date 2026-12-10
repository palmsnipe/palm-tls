#!/usr/bin/env python3
"""Profile the linked P-256 verification step with alternating ECDSA signers."""
import argparse
import csv
from hashlib import sha256
from pathlib import Path
import sys

import unicorn
from unicorn.m68k_const import UC_M68K_REG_A7

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tests'))
from p256_verify_68k_test import Verifier
from crypto_oracle_test import G, N, multiply


def scalar(label):
    return int.from_bytes(sha256(label.encode()).digest(), 'big') % (N - 1) + 1


def signature(signer, sequence):
    key = scalar('signer ' + signer)
    nonce = scalar(f'nonce {signer} {sequence}')
    digest = scalar(f'message {sequence}')
    r = multiply(nonce, G)[0] % N
    s = (digest + r * key) * pow(nonce, -1, N) % N
    inverse_s = pow(s, -1, N)
    return digest * inverse_s % N, multiply(key, G), r * inverse_s % N, r, True


def profile(build, elf, nm, writer):
    machine = Verifier(elf, nm)
    table_builder = machine.symbols['BuildVerifyTable']
    calls = instructions = depth = 0

    def step(cpu, pc, size, userdata):
        nonlocal calls, instructions, depth
        instructions += 1
        calls += pc == table_builder
        depth = max(depth, machine.STACK - cpu.reg_read(UC_M68K_REG_A7))

    machine.cpu.hook_add(unicorn.UC_HOOK_CODE, step)
    for sequence, signer in enumerate(('issuer', 'server', 'issuer', 'server')):
        calls = instructions = depth = 0
        machine.verify(*signature(signer, sequence))
        writer.writerow((build, sequence, signer, calls, instructions, depth))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('build', 'sequence', 'signer', 'table_builds', 'instructions', 'peak_stack_bytes'))
    profile('baseline', args.baseline, args.nm, writer)
    profile('candidate', args.candidate, args.nm, writer)
