#!/usr/bin/env python3
"""Compare native ref10 multiplication and squaring on two Palm OS ARM images."""
import argparse
import csv
import importlib.util
import os
import random
from pathlib import Path
import runpy
import sys

BASE = Path(__file__).resolve().parent.parent
OPS = ('ed25519_mul', 'ed25519_square', 'ed25519_square_double')
P = 2**255 - 19
WIDTHS = [26, 25] * 5


def encode(limbs):
    return b''.join(limb.to_bytes(4, 'big', signed=True) for limb in limbs)


def element(value):
    # Split a centered integer into ten centered ref10 digits.
    value %= P
    if value > P // 2:
        value -= P
    limbs = []
    for width in WIDTHS:
        half = 1 << (width - 1)
        limb = (value + half) % (2 * half) - half
        limbs.append(limb)
        value = (value - limb) >> width
    assert value == 0
    return encode(limbs)


def vectors():
    a = int.from_bytes(bytes(range(64, 96)), 'big')
    b = int.from_bytes(bytes(range(32, 64)), 'little')
    return element(a), element(b), [element(a*b), element(a*a), element(2*a*a)]


class Compare:
    """Run the independent field oracle and also require identical limb encodings."""

    def __init__(self, before, after):
        self.before = before
        self.after = after

    def invoke(self, data, skew=0):
        old = data.copy()
        expected = self.before.invoke(old, skew)
        status = self.after.invoke(data, skew)
        assert status == expected and data == old, ('field response mismatch', data[1], skew)
        return status


def count(args):
    probe = runpy.run_path(str(BASE / '2026-12-03-arm-aes-cache/count-records.py'))['Probe']
    from crypto_oracle_test import LEFT, RIGHT, OUTPUT, SUCCESS, ed25519_field, request
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(['cpu', 'operation', 'offset'] + [f'{label}_{field}'
                    for label in ('before', 'after') for field in ('instructions', 'touched', 'reserved')])
    left, right, results = vectors()
    for cpu in ('pxa255', 'pxa270'):
        probes = [probe(path, cpu, stack) for path in (args.before, args.after) for stack in (False, True)]
        probes[0].instructions = probes[2].instructions = 0
        ed25519_field(Compare(probes[0].arm, probes[2].arm), random.Random(25519))
        for op, name in enumerate(OPS):
            for offset in range(4):
                row = [cpu, name, offset]
                for meter in probes:
                    data = request(10)
                    data[1] = op
                    data[LEFT:LEFT+40], data[RIGHT:RIGHT+40] = left, right
                    expected = data.copy()
                    expected[OUTPUT:OUTPUT+40] = results[op]
                    meter.instructions = meter.touched = meter.reserved = 0
                    assert meter.arm.invoke(data, offset) == SUCCESS
                    assert data == expected, (cpu, op, offset)
                    row.extend([meter.touched, meter.reserved] if meter.stack else [meter.instructions])
                writer.writerow(row)


def include():
    left, right, results = vectors()
    arrays = dict(kLeft=left, kRight=right, kExpected=b''.join(results))
    return ''.join(f'static const unsigned char {name}[] = {{' + ','.join(map(str, data)) + '};\n'
                   for name, data in arrays.items())


def paired(args):
    spec = importlib.util.spec_from_file_location('paired', BASE / '2026-12-11-arm-poly1305/paired.py')
    study = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(study)
    study.vectors = include
    study.OPERATIONS = OPS
    study.ITERATIONS = (8192,) * 3
    study.LENGTHS = (40,) * 3
    study.BATCH = r'''
#include "bench_vectors.inc"
static int Batch(BenchContext *context, UInt16 op, UInt16 count, UInt32 *elapsed)
{
    UInt8 *request = context->record + (-(UInt32)context->record & 3U);
    NativeFuncType *entry = (NativeFuncType *)context->entry;
    MemSet(request, sizeof(context->request), 0);
    request[0] = PALM_TLS_ARMLET_VERSION;
    request[1] = (UInt8)op;
    request[3] = PALM_TLS_ARMLET_COMMAND_ED25519_FIELD;
    MemMove(request + PALM_TLS_ARMLET_LEFT_OFFSET, kLeft, 40);
    MemMove(request + PALM_TLS_ARMLET_RIGHT_OFFSET, kRight, 40);
    UInt32 start = context->clock();
    for (UInt16 i = 0; i < count; i++)
        if (PceNativeCall(entry, request) != PALM_TLS_ARMLET_SUCCESS) return 0;
    *elapsed = context->clock() - start;
    return MemCmp(request + PALM_TLS_ARMLET_OUTPUT_OFFSET, kExpected + op * 40, 40) == 0 &&
           MemCmp(request + PALM_TLS_ARMLET_LEFT_OFFSET, kLeft, 40) == 0 &&
           MemCmp(request + PALM_TLS_ARMLET_RIGHT_OFFSET, kRight, 40) == 0;
}
'''
    start = study.PAIRS.index('        const char *name')
    end = study.PAIRS.index('        Show(name);')
    study.PAIRS = study.PAIRS[:start] + '''
        const char *name = op == 0 ? "ed25519_mul" :
            (op == 1 ? "ed25519_square" : "ed25519_square_double");
        UInt16 count = 8192, length = 40;
''' + study.PAIRS[end:]
    study.execute(args.work.resolve(), args.before, args.after, 'check' if args.check else 'all')


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--work', type=Path, help='time paired PRCs instead of counting flat binaries')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    if not __debug__ or (args.check and not args.work):
        parser.error('keep assertions enabled and provide --work for paired checks')
    paired(args) if args.work else count(args)
