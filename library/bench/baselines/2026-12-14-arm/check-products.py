#!/usr/bin/env python3
"""Check every ARM multiplication width and Montgomery carry boundaries."""
import argparse
import csv
from pathlib import Path
import random
import runpy
import sys

BASE = Path(__file__).resolve().parent.parent
rsa = runpy.run_path(str(BASE / '2026-12-10-arm-rsa/count-rsa.py'))
digits = rsa['digits']
measure = rsa['measure']
ALIASES = ('left', 'right', 'separate', 'left')


def check(probe):
    rng = random.Random(115)
    for width in range(1, 129):
        x = (1 << (32 * width)) - 1
        for offset in range(4):
            y = x if offset < 2 else rng.randrange(x)
            measure(probe, 11, digits(x), digits(y), digits(x * y), offset, ALIASES[offset])
    for bits in (384, 2048, 4096):
        radix = 1 << bits
        moduli = [radix // 2 + 1, radix - 1, radix - 3]
        moduli.extend(rng.randrange(radix // 2, radix) | 1 for _ in range(4))
        for m in moduli:
            inverse = pow(radix, -1, m)
            bound = m * radix
            values = (bound - 1, bound - radix + 1, bound - radix, radix - 1,
                      0, m, rng.randrange(bound))
            for i, x in enumerate(values):
                offset = i % 4
                measure(probe, 12, digits(x), digits(m), digits(x * inverse % m),
                        offset, ALIASES[offset])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('keep assertions enabled')
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('cpu', 'limbs', 'before', 'after'))
    for cpu in ('pxa255', 'pxa270'):
        probes = [rsa['meter'].Probe(image, cpu, False) for image in (args.before, args.after)]
        for probe in probes:
            check(probe)
        for width in range(1, 33):
            x = (1 << (32 * width)) - 1
            counts = [measure(p, 0, digits(x), digits(x), digits(x * x), 0, 'separate')[0]
                      for p in probes]
            writer.writerow([cpu, width, *counts])


if __name__ == '__main__':
    main()
