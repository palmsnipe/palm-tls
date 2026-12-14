#!/usr/bin/env python3
"""Compare the first three rounds cumulatively in a single paired Palm OS run."""
import argparse
import hmac
import os
from pathlib import Path
import runpy

BASE = Path(__file__).resolve().parent.parent
clear = runpy.run_path(str(BASE / '2026-12-11-arm-clear/paired.py'))
probe = clear['paired']


def vectors():
    # Keep the original 32-byte key and message, use a 48-byte output.
    digest = hmac.digest(bytes(range(32)), bytes(range(32)), 'sha384')
    lines = [line for line in clear['vectors']().splitlines() if 'kHmac' not in line]
    lines.append('static const unsigned char kHmac[] = {' + ','.join(map(str, digest)) + '};')
    return '\n'.join(lines) + '\n'


probe.vectors = vectors
probe.OPERATIONS = ('chacha_37', 'gcm_uncached_37', 'hmac_sha384_32')
probe.ITERATIONS = (8192, 4096, 1024)
probe.BATCH = (probe.BATCH.replace('COMMAND_HMAC_SHA256', 'COMMAND_HMAC_SHA384')
               .replace('kHmac, 32', 'kHmac, 48'))
probe.PAIRS = (probe.PAIRS.replace('hmac_sha256_32', 'hmac_sha384_32')
               .replace('8192 : 4096', '8192 : (op == 1 ? 4096 : 1024)'))

if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    if not __debug__:
        parser.error('keep assertions enabled')
    probe.execute(args.work.resolve(), args.before, args.after, 'check' if args.check else 'all')
