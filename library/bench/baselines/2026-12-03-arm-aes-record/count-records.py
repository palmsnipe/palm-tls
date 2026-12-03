#!/usr/bin/env python3
"""Compare checked streaming and single-call AES-GCM records on the two XScale models."""
import argparse
import csv
import importlib.util
from pathlib import Path
import sys

import unicorn

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import Arm, LEFT, SUCCESS, aes_whole_invoke, aes_whole_request

# Reuse the preceding experiment's vectors and independent streaming driver.
spec = importlib.util.spec_from_file_location('stream_aes', HERE.parent / '2026-12-03-arm-aes-gcm/count-aes.py')
stream = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stream)


def measure(image, cpu, direct, cases, stack, writer):
    arm = Arm(image, cpu)
    instructions = touched = reserved = 0
    if stack:
        entry_sp = arm.STACK + 0x10000

        def memory_access(machine, kind, address, size, value, user_data):
            nonlocal touched
            touched = max(touched, entry_sp - address)

        def check_sp(machine, address, size, user_data):
            nonlocal reserved
            reserved = max(reserved, entry_sp - machine.reg_read(arm.regs.UC_ARM_REG_SP))

        arm.machine.hook_add(unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, memory_access,
                             begin=arm.STACK, end=entry_sp - 1)
        arm.machine.hook_add(unicorn.UC_HOOK_CODE, check_sp)
    else:
        def count(machine, address, size, user_data):
            nonlocal instructions
            instructions += size // 4

        arm.machine.hook_add(unicorn.UC_HOOK_BLOCK, count)
    arm.machine.ctl_remove_cache(arm.CODE, arm.CODE + 0x10000)

    # The streaming command always consumes the right operand and writes the
    # output operand. Their alignment is fixed entirely by the request address.
    layouts = [('request', None, None, None)]
    if direct:
        layouts = [('disjoint', 0, 0, 0), ('disjoint', 1, 0, 2), ('disjoint', 0, 2, 1),
                   ('disjoint', 2, 3, 0), ('in-place', 0, 0, 0), ('in-place', 3, 3, 2)]
    for req_skew in range(4):
        for layout, src, dst, aad in layouts:
            for vector in cases:
                for decrypt in (False, True):
                    instructions = touched = reserved = 0
                    if direct:
                        data, memory, offset = aes_whole_request(
                            vector, arm.DATA + 0x2000, decrypt, 16, src, dst, aad, layout)
                        expected = memory.copy()
                        output = bytes.fromhex(vector['plaintext' if decrypt else 'ciphertext'])
                        expected[offset:offset + len(output)] = output
                        status = aes_whole_invoke(arm, data, req_skew, memory)
                        if (status != SUCCESS or expected != memory or
                                data[LEFT + 68:LEFT + 84].hex() != vector['tag']):
                            raise ValueError(f'whole AES-GCM output/tag failed on {cpu}, offset {req_skew}')
                        calls = 1
                    else:
                        def invoke(data):
                            if arm.invoke(data, req_skew) != SUCCESS:
                                raise ValueError('streaming AES-GCM command failed')
                        calls = len(stream.record(invoke, vector, decrypt))
                    metrics = (touched, reserved) if stack else (instructions,)
                    if min(metrics) <= 0:
                        raise ValueError('empty native trace')
                    writer.writerow((image.name, cpu, len(vector['key']) * 4,
                                     'decrypt' if decrypt else 'encrypt', len(vector['aad']) // 2,
                                     len(vector['plaintext']) // 2, req_skew, layout, src, dst, aad, calls,
                                     *metrics))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path, help='ARM image supporting the streaming command')
    parser.add_argument('candidate', type=Path, help='ARM image supporting the direct record command')
    parser.add_argument('--stack', action='store_true',
                        help='measure deepest byte touched and lowest SP for 513-byte records')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('peak_touched_bytes', 'peak_reserved_bytes') if args.stack else ('arm_instructions',)
    writer.writerow(('image', 'cpu', 'key_bits', 'direction', 'aad_bytes', 'record_bytes',
                     'request_offset', 'layout', 'input_offset', 'output_offset', 'aad_offset',
                     'native_calls', *metrics))
    cases = stream.vectors(args.stack)
    for image, direct in ((args.baseline, False), (args.candidate, True)):
        for cpu in ('pxa255', 'pxa270'):
            measure(image, cpu, direct, cases, args.stack, writer)


if __name__ == '__main__':
    main()
