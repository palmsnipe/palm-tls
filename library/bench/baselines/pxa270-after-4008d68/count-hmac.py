#!/usr/bin/env python3
"""Check all short HMAC key and message length combinations on PXA270."""
import argparse
import csv
import hmac
from pathlib import Path
import runpy
import sys

base = Path(__file__).resolve().parents[1]
probe = runpy.run_path(str(base / '2026-12-10-arm-hkdf-sha384/count-hmac384.py'))


def measure(images, digest, command, key_limit, message_limit, offset):
    key = bytes((i * 17 + 91) % 256 for i in range(key_limit))
    message = bytes((i * 73 + 41) % 256 for i in range(message_limit))
    saved = []
    for k in range(key_limit + 1):
        for m in range(message_limit + 1):
            expected = hmac.digest(key[:k], message[:m], digest)
            for image in images:
                image.instructions = 0
                result = probe['invoke'](image, offset, command, key[:k], message[:m], len(expected))
                if result != expected or image.instructions <= 0:
                    raise ValueError(f'{digest} failed for key {k}, message {m}, offset {offset}')
            saved.append(images[0].instructions - images[1].instructions)
    return len(saved), min(saved), max(saved)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    args = parser.parse_args()
    images = [probe['meter'].Probe(path, 'pxa270', False)
              for path in (args.baseline, args.candidate)]
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(['cpu', 'digest', 'max_key_bytes', 'max_message_bytes', 'request_offset',
                     'cases', 'min_instructions_saved', 'max_instructions_saved'])
    for digest, command, keys, messages in [('sha256', 15, 64, 119), ('sha384', 19, 128, 111)]:
        for offset in range(4):
            counts = measure(images, digest, command, keys, messages, offset)
            writer.writerow(['pxa270', digest, keys, messages, offset, *counts])


if __name__ == '__main__':
    main()
