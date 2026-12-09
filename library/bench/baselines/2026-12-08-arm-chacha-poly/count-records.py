#!/usr/bin/env python3
"""Compare two ChaCha20-Poly1305 ARM images against OpenSSL on PXA255 and PXA270."""
import argparse
import csv
import importlib.util
from itertools import product
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TESTS = HERE.parents[2] / 'tests'
sys.path.insert(0, str(TESTS))
from crypto_oracle_test import LEFT, SUCCESS, request

# Reuse just the Unicorn instruction counter and stack hooks from the AES probes.
spec = importlib.util.spec_from_file_location('meter', HERE.parent / '2026-12-03-arm-aes-cache/count-records.py')
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)


def vectors(stack):
    sizes = [(513, n) for n in (0, 13, 516)] if stack else [
        (n, 13) for n in (16, 64, 65, 512, 4096, 16384)]
    inputs = [dict(key=bytes(range(32)).hex(), nonce=bytes(range(12)).hex(),
                   aad=bytes(i % 256 for i in range(aad)).hex(),
                   plaintext=bytes(i % 256 for i in range(length)).hex()) for length, aad in sizes]
    return json.loads(subprocess.check_output(['node', str(TESTS / 'chacha_oracle.mjs')],
                                              input=json.dumps(inputs).encode()))


def measure(probe, vector, decrypt, skew, layout, src_offset, dst_offset, aad_offset):
    arm = probe.arm
    base = arm.DATA + 0x2000
    source = bytes.fromhex(vector['ciphertext' if decrypt else 'plaintext'])
    result = bytes.fromhex(vector['plaintext' if decrypt else 'ciphertext'])
    aad = bytes.fromhex(vector['aad'])
    src, dst, header = 16 + src_offset, 0x5000 + dst_offset, 0xa000 + aad_offset
    if layout == 'in-place':
        dst = src
    memory = bytearray([0xa5]) * (header + len(aad) + 16)
    memory[src:src + len(source)] = source
    memory[header:header + len(aad)] = aad
    arm.machine.mem_write(base, bytes(memory))
    memory[dst:dst + len(result)] = result

    data = request(9)
    data[LEFT] = decrypt
    state = b'expand 32-byte k' + bytes.fromhex(vector['key']) + bytes(4) + bytes.fromhex(vector['nonce'])
    for i in range(0, 64, 4):
        data[LEFT + 4 + i:LEFT + 8 + i] = state[i:i + 4][::-1]
    fields = (base + src, base + dst, len(source), base + header, len(aad))
    data[LEFT + 68:LEFT + 88] = b''.join(n.to_bytes(4, 'big') for n in fields)
    if decrypt:
        data[LEFT + 88:LEFT + 104] = bytes.fromhex(vector['tag'])

    probe.instructions = probe.touched = probe.reserved = 0
    status = arm.invoke(data, skew)
    if (status != SUCCESS or data[LEFT + 4:LEFT + 68] != bytes(64) or
            data[LEFT + 88:LEFT + 104].hex() != vector['tag'] or
            arm.machine.mem_read(base, len(memory)) != memory):
        raise ValueError(f'ChaCha20-Poly1305 mismatch at request offset {skew}, size {len(source)}')
    metrics = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    if min(metrics) <= 0:
        raise ValueError('empty native trace')
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--stack', action='store_true', help='measure deepest access and SP reservation')
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'direction', 'aad_bytes', 'record_bytes', 'request_offset',
                     'layout', 'input_offset', 'output_offset', 'aad_offset',
                     *(f'{image}_{m}' for image in ('baseline', 'candidate') for m in metrics)))
    cases = vectors(args.stack)
    layouts = [('disjoint', 0, 0, 0), ('disjoint', 1, 0, 2),
               ('disjoint', 0, 3, 1), ('disjoint', 2, 2, 2),
               ('in-place', 0, 0, 0), ('in-place', 1, 1, 3)]
    for cpu in ('pxa255', 'pxa270'):
        baseline = meter.Probe(args.baseline, cpu, args.stack)
        candidate = meter.Probe(args.candidate, cpu, args.stack)
        for skew, layout, vector, decrypt in product(range(4), layouts, cases, (False, True)):
            case = (vector, decrypt, skew, *layout)
            writer.writerow((cpu, 'decrypt' if decrypt else 'encrypt', len(vector['aad']) // 2,
                             len(vector['plaintext']) // 2, skew, *layout,
                             *measure(baseline, *case), *measure(candidate, *case)))


if __name__ == '__main__':
    main()
