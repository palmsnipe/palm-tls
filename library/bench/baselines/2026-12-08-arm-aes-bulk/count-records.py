#!/usr/bin/env python3
"""Compare first-use and reused AES-GCM contexts on two command-18 ARM images."""
import argparse
import csv
import importlib.util
from itertools import product
from pathlib import Path
import sys

# Keep the OpenSSL vectors, checked ARM invocations and stack hooks identical
# to the previous comparison. Both builds now support cached records.
PREVIOUS = Path(__file__).resolve().parents[1] / '2026-12-03-arm-aes-cache/count-records.py'
spec = importlib.util.spec_from_file_location('cache_records', PREVIOUS)
records = importlib.util.module_from_spec(spec)
spec.loader.exec_module(records)


def measure(probe, case):
    cache = bytearray(records.AES_CACHE_SIZE)
    cold = probe.record(*case, cache, True)
    warm = probe.record(*case, cache, False)
    return cold + warm


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--stack', action='store_true', help='measure deepest memory access and SP depth')
    args = parser.parse_args()

    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    columns = product(('baseline', 'candidate'), ('cold', 'warm'), metrics)
    writer.writerow(('cpu', 'key_bits', 'direction', 'aad_bytes', 'record_bytes', 'request_offset',
                     'layout', 'input_offset', 'output_offset', 'aad_offset',
                     *('_'.join(parts) for parts in columns)))

    vectors = records.vectors.vectors(args.stack)
    layouts = [('disjoint', 0, 0, 0), ('disjoint', 1, 0, 2), ('in-place', 1, 1, 1)]
    for cpu in ('pxa255', 'pxa270'):
        baseline = records.Probe(args.baseline, cpu, args.stack)
        candidate = records.Probe(args.candidate, cpu, args.stack)
        for skew, layout, vector, decrypt in product(range(4), layouts, vectors, (False, True)):
            case = (vector, decrypt, skew, *layout)
            writer.writerow((cpu, len(vector['key']) * 4, 'decrypt' if decrypt else 'encrypt',
                             len(vector['aad']) // 2, len(vector['plaintext']) // 2, skew, *layout,
                             *measure(baseline, case), *measure(candidate, case)))


if __name__ == '__main__':
    main()
