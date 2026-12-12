#!/usr/bin/env python3
"""Check the signed ARM tables and count complete P-256 command 21 requests."""
import argparse
import csv
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import ERROR, G, LEFT, N, OUTPUT, P, SUCCESS, integer, multiply, point, request

Probe = runpy.run_path(str(HERE.parent / '2026-12-08-arm-p256/count-p256.py'))['meter'].Probe


def check_table(image, width, windows):
    # Reconstruct each point directly from its signed integer coefficient.
    table = bytearray()
    for group in range(4):
        for row in range(1 << (width - 1)):
            signs = row | (1 << (width - 1))
            k = sum((1 if signs >> i & 1 else -1) << ((4 * i + group) * windows)
                    for i in range(width))
            for coordinate in multiply(k, G):
                table.extend(((coordinate << 256) % P).to_bytes(32, 'little'))
    blob = image.read_bytes()
    if blob.count(table) != 1 or blob.index(table) % 4:
        raise ValueError(f'expected one aligned generator table in {image.name}')


def measure(probe, draw, skew):
    data = request(21)
    data[LEFT:] = b'\xa5' * (len(data) - LEFT + 16)
    data[LEFT:LEFT + 40] = draw.to_bytes(40, 'big')
    expected = data.copy()
    k = draw % N
    if k:
        expected[OUTPUT:OUTPUT + 96] = integer(k) + point(multiply(k, G))
    probe.instructions = 0
    status = probe.arm.invoke(data, skew)
    if data != expected or status != (SUCCESS if k else ERROR) or probe.instructions <= 0:
        raise ValueError(f'key generation failed at offset {skew}')
    return probe.instructions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--compact', type=Path, help='also measure the five-tooth experiment')
    args = parser.parse_args()
    images = {'baseline': args.baseline, 'candidate': args.candidate}
    check_table(args.candidate, 6, 11)
    if args.compact:
        images['compact'] = args.compact
        check_table(args.compact, 5, 13)
    draws = {'paired': int.from_bytes(bytes(range(40, 0, -1)), 'big'), 'one': 1,
             'minus_one': N - 1, 'maximum': (1 << 320) - 1, 'zero_residue': N << 64}
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('cpu', 'draw', 'request_offset', *(f'{name}_instructions' for name in images)))
    for cpu in ('pxa255', 'pxa270'):
        probes = [Probe(image, cpu, False) for image in images.values()]
        for skew in range(4):
            for name, draw in draws.items():
                writer.writerow((cpu, name, skew, *(measure(p, draw, skew) for p in probes)))


if __name__ == '__main__':
    main()
