#!/usr/bin/env python3
"""Measure checked uncached, first-use and warm AES-GCM records on both XScale models."""
import argparse
import csv
import importlib.util
from pathlib import Path
import sys

import unicorn

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import (
    AES_CACHE_SIZE, Arm, LEFT, SUCCESS, aes_cache_attach, aes_whole_invoke, aes_whole_request,
)

# Use the same workload and OpenSSL reference vectors as the preceding comparisons.
spec = importlib.util.spec_from_file_location('aes_vectors', HERE.parent / '2026-12-03-arm-aes-gcm/count-aes.py')
vectors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vectors)


class Probe:
    def __init__(self, image, cpu, stack):
        self.arm = arm = Arm(image, cpu)
        self.stack = stack
        if stack:
            entry_sp = arm.STACK + 0x10000

            def touch(machine, kind, address, size, value, user_data):
                self.touched = max(self.touched, entry_sp - address)

            def check_sp(machine, address, size, user_data):
                self.reserved = max(self.reserved, entry_sp - machine.reg_read(arm.regs.UC_ARM_REG_SP))

            arm.machine.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, touch,
                                 begin=arm.STACK, end=entry_sp - 1)
            arm.machine.hook_add(unicorn.UC_HOOK_CODE, check_sp)
        else:
            def count(machine, address, size, user_data):
                self.instructions += size // 4

            arm.machine.hook_add(unicorn.UC_HOOK_BLOCK, count)
        arm.machine.ctl_remove_cache(arm.CODE, arm.CODE + 0x10000)

    def record(self, vector, decrypt, skew, layout, src, dst, aad, cache=None, prepare=False):
        base = self.arm.DATA + 0x2000
        data, memory, output = aes_whole_request(vector, base, decrypt, 16, src, dst, aad, layout)
        if cache is not None:
            origin = aes_cache_attach(data, memory, base, cache, prepare)
        expected = memory.copy()
        payload = bytes.fromhex(vector['plaintext' if decrypt else 'ciphertext'])
        expected[output:output + len(payload)] = payload
        self.instructions = self.touched = self.reserved = 0
        status = aes_whole_invoke(self.arm, data, skew, memory)
        if cache is not None and prepare:
            cache[:] = memory[origin:origin + AES_CACHE_SIZE]
            expected[origin:origin + AES_CACHE_SIZE] = cache
        if (status != SUCCESS or memory != expected or
                data[LEFT + 68:LEFT + 84].hex() != vector['tag']):
            raise ValueError(f'AES-GCM output, tag or context mismatch at offset {skew}')
        metrics = (self.touched, self.reserved) if self.stack else (self.instructions,)
        if min(metrics) <= 0:
            raise ValueError('empty native trace')
        return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path, help='ARM image with whole-record command 17')
    parser.add_argument('candidate', type=Path, help='ARM image with cached record command 18')
    parser.add_argument('--stack', action='store_true', help='measure stack access and SP depth')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'key_bits', 'direction', 'aad_bytes', 'record_bytes', 'request_offset',
                     'layout', 'input_offset', 'output_offset', 'aad_offset',
                     *(f'{mode}_{m}' for mode in ('uncached', 'cold', 'warm') for m in metrics)))
    cases = vectors.vectors(args.stack)
    layouts = [('disjoint', 0, 0, 0), ('disjoint', 1, 0, 2), ('in-place', 1, 1, 1)]
    for cpu in ('pxa255', 'pxa270'):
        previous = Probe(args.baseline, cpu, args.stack)
        candidate = Probe(args.candidate, cpu, args.stack)
        for skew in range(4):
            for layout, src, dst, aad in layouts:
                for vector in cases:
                    for decrypt in (False, True):
                        case = (vector, decrypt, skew, layout, src, dst, aad)
                        cache = bytearray(AES_CACHE_SIZE)
                        baseline = previous.record(*case)
                        cold = candidate.record(*case, cache, True)
                        warm = candidate.record(*case, cache, False)
                        writer.writerow((cpu, len(vector['key']) * 4, 'decrypt' if decrypt else 'encrypt',
                                         len(vector['aad']) // 2, len(vector['plaintext']) // 2, skew,
                                         layout, src, dst, aad, *baseline, *cold, *warm))


if __name__ == '__main__':
    main()
