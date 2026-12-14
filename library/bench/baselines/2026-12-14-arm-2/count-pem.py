#!/usr/bin/env python3
"""Measure two linked TLS 1.3 builds that both support native PEM scanning."""
import argparse
import base64
import csv
import hashlib
from pathlib import Path
import re
import runpy
import sys

BASE = Path(__file__).resolve().parent.parent
probe = runpy.run_path(str(BASE / '2026-12-11-arm-pem/count-pem.py'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('before', 'after', 'bundle', 'nm'):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('enable assertions')
    source = args.bundle.read_bytes()
    blocks = re.findall(probe['BEGIN'] + rb'.*?' + probe['END'] + rb'[\r\n]*', source, re.S)
    assert blocks and b''.join(blocks) == source
    records = [(block, base64.b64decode(b''.join(block.splitlines()[1:-1]), validate=True))
               for block in blocks]
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('cpu', 'build', 'mode', 'anchors', 'pem_bytes', 'der_bytes', 'pem_sha256',
                  'instructions_68k', 'instructions_arm', 'base64_calls', 'scan_calls',
                  'base64_instructions_arm', 'scan_instructions_arm'))
    for cpu in ('pxa255', 'pxa270'):
        for name in ('before', 'after'):
            machine = probe['Pem'](getattr(args, name), args.nm, cpu)
            assert machine.has_scan
            for enabled in (True, False):
                probe['controls'](machine, enabled)
                for count in sorted({1, len(records)}):
                    sample = records[:count]
                    data = b''.join(x for x, _ in sample)
                    result = machine.run(data, sample, enabled)
                    assert result[2:4] == ((count, count) if enabled else (0, 0))
                    out.writerow((cpu, name, 'arm' if enabled else 'disabled', count, len(data),
                                  sum(len(der) for _, der in sample), hashlib.sha256(data).hexdigest(),
                                  *result))


if __name__ == '__main__':
    main()
