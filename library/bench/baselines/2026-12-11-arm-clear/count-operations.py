#!/usr/bin/env python3
"""Measure checked native operations on two ARM images, excluding AES cache setup."""
import argparse
import csv
import json
from pathlib import Path
import runpy
import subprocess
import sys

BASE = Path(__file__).resolve().parent.parent
CHACHA = runpy.run_path(str(BASE / '2026-12-08-arm-chacha-poly/count-records.py'))
SHA256 = runpy.run_path(str(BASE / '2026-12-08-arm-sha256/count-sha256.py'))
SHA512 = runpy.run_path(str(BASE / '2026-12-10-arm-sha512/count-sha512.py'))
# The ChaCha probe imports the AES cache probe and its instruction and stack hooks.
meter = CHACHA['meter']


def vectors(cipher, key_bytes):
    oracle = CHACHA['TESTS'] / f'{cipher}_oracle.mjs'
    inputs = [dict(key=bytes(range(key_bytes)).hex(), nonce=n.to_bytes(12, 'big').hex(),
                   aad=bytes(range(5)).hex(), plaintext=bytes(i % 256 for i in range(n)).hex())
              for n in (37, 16384)]
    return json.loads(subprocess.check_output(['node', str(oracle)], input=json.dumps(inputs).encode()))


def measure(probe, offset, records, hashes, states):
    metrics = {}
    # In-place data and AAD are word aligned. Only the request offset varies.
    layout = (offset, 'in-place', 0, 0, 0)
    cache = bytearray(meter.AES_CACHE_SIZE)
    probe.record(records[0][0], False, *layout, cache, True)
    for aes, chacha in records:
        size = len(aes['plaintext']) // 2
        if probe.stack and size == 16384:
            continue
        for decrypt, direction in enumerate(('seal', 'open')):
            metrics['aes128_gcm_uncached_' + direction, size] = probe.record(aes, decrypt, *layout)
            metrics['aes128_gcm_cached_' + direction, size] = probe.record(aes, decrypt, *layout, cache)
            metrics['chacha20_poly1305_' + direction, size] = CHACHA['measure'](
                probe, chacha, decrypt, *layout)

    for helper, case in hashes:
        label = case[0]
        result = helper['measure'](probe, offset, *case)
        if helper is SHA512:
            # Compare the complete returned state, including SHA-384's two
            # trailing words that are absent from the public digest.
            state, result = result
            if states.setdefault(label, state) != state:
                raise ValueError(f'{label}, offset {offset}: native state mismatch')
        metrics[label[0], label[-1]] = result
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    args = parser.parse_args()
    records = list(zip(vectors('aes', 16), vectors('chacha', 32)))
    # Single padded blocks, plus four-compression HMACs with a digest-sized key and message.
    hashes = [(SHA256, c) for c in SHA256['cases'](False)
              if c[0] in (('sha256', 1, '', 3), ('hmac_sha256', 4, 32, 32))]
    hashes.extend((SHA512, c) for c in SHA512['cases']()
                  if c[0] in (('sha384', 14, 1, 0, 3), ('sha512', 14, 1, 0, 3),
                              ('hmac_sha384', 19, 4, 48, 48)))
    if len(hashes) != 5 or len(records) != 2:
        raise ValueError('missing test vectors')
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(('cpu', 'operation', 'message_bytes', 'request_offset',
                     *(f'{image}_{metric}' for image in ('baseline', 'candidate')
                       for metric in ('instructions', 'touched_bytes', 'reserved_bytes'))))
    for cpu in ('pxa255', 'pxa270'):
        probes = [meter.Probe(image, cpu, stack)
                  for image in (args.baseline, args.candidate) for stack in (False, True)]
        for offset in range(4):
            states = {}
            before, old_stack, after, new_stack = [
                measure(p, offset, records, hashes, states) for p in probes]
            for key in before:
                if key[1] == 16384:
                    old_stack[key] = new_stack[key] = ('', '')
                writer.writerow((cpu, *key, offset, *before[key], *old_stack[key],
                                 *after[key], *new_stack[key]))


if __name__ == '__main__':
    main()
