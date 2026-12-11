#!/usr/bin/env python3
"""Check the linked 68000 GHASH multiply and complete wolfSSL AES-GCM records."""
import argparse
import json
from pathlib import Path
import random
import statistics
import struct
import subprocess

import unicorn as uc

from p256_fixed_68k_test import M68k


def multiply(x, h):
    # Standard GHASH bit order, advancing the multiplicand instead of the sum.
    v = int.from_bytes(x, 'big')
    total = 0
    for octet in h:
        for bit in range(7, -1, -1):
            if octet & (1 << bit):
                total ^= v
            v = (v >> 1) ^ ((0xe1 << 120) if v & 1 else 0)
    return total.to_bytes(16, 'big')


def check_products(machine, baseline=False):
    rng = random.Random(68000)
    full = b'\xff' * 16
    pairs = [(bytes(16), bytes(16)), (full, full), (full, bytes(16)),
             (bytes(16), full), (b'\xaa' * 16, b'\x55' * 16)]
    pairs.extend((rng.randbytes(16), rng.randbytes(16)) for _ in range(256))
    for bit in range(128):
        unit = (1 << bit).to_bytes(16, 'big')
        pairs.extend(((unit, full), (full, unit)))
    traces = set()
    cpu = machine.cpu

    def aligned(cpu, access, address, size, value, data):
        assert size == 1 or not address & 1, (address, size)

    hook = cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, aligned)
    try:
        for i, (x, h) in enumerate(pairs):
            # Hold addresses fixed for the execution trace comparisons.
            trace = i < 16
            src = 0x101000 + (0 if trace else i % 4)
            key = 0x102000 + (0 if trace else (i // 4) % 4)
            cpu.mem_write(src - 2, b'OK' + x + b'OK')
            cpu.mem_write(key - 2, b'OK' + h + b'OK')
            _, events = machine.invoke('GMULT', (src, key), trace)
            assert cpu.mem_read(src - 2, 20) == b'OK' + multiply(x, h) + b'OK'
            assert cpu.mem_read(key - 2, 20) == b'OK' + h + b'OK'
            if trace:
                traces.add(events)
    finally:
        cpu.hook_del(hook)
    if not baseline:
        assert len(traces) == 1, 'GHASH multiplication has data-dependent execution or addresses'
    return len(pairs), len(traces)


def profile(machine):
    rng = random.Random(68001)
    counts = []
    for _ in range(32):
        machine.cpu.mem_write(0x101000, rng.randbytes(32))
        _, events = machine.invoke('GMULT', (0x101000, 0x101010), True)
        counts.append(events[0])
    return statistics.median(counts), min(counts), max(counts)


def records(machine):
    rng = random.Random(68128)
    vectors = []
    for length in (0, 1, 15, 16, 17, 31, 32, 127, 255, 511, 512, 513, 1024, 16384):
        for aad in (0, 5, 13, 16, 19):
            vectors.append(dict(key=rng.randbytes(16).hex(), nonce=rng.randbytes(12).hex(),
                                aad=rng.randbytes(aad).hex(), plaintext=rng.randbytes(length).hex()))
    for length in (1, 8, 15, 16, 17, 32):
        vectors.append(dict(key=rng.randbytes(32).hex(), nonce=rng.randbytes(length).hex(),
                            aad=rng.randbytes(13).hex(), plaintext=rng.randbytes(37).hex()))
    oracle = Path(__file__).with_name('aes_oracle.mjs')
    expected = json.loads(subprocess.check_output(['node', str(oracle)], input=json.dumps(vectors).encode()))
    cpu = machine.cpu
    aes, key, iv, aad, tag = 0x101000, 0x102000, 0x102100, 0x102200, 0x102300
    for index, vector in enumerate(expected):
        v = {k: bytes.fromhex(value) for k, value in vector.items()}
        size = len(v['plaintext'])
        shift = index % 4
        src = 0x103000 + shift
        dst = src if index % 3 == 0 else 0x108000 + 3 - shift
        count = (16, 12, 15)[index % 3]
        for name, address in [('key', key), ('nonce', iv)]:
            cpu.mem_write(address + shift, v[name])
        assert machine.invoke('wc_AesInit', struct.pack('>IIh', aes, 0, -2), False)[0] == 0
        assert machine.invoke('wc_AesGcmSetKey', (aes, key + shift, len(v['key'])), False)[0] == 0
        args = (aes, dst, src, size, iv + shift, len(v['nonce']), tag + shift, count,
                aad + shift, len(v['aad']))
        operations = ['encrypt', 'decrypt', 'bad_tag']
        if size:
            operations.append('bad_ciphertext')
        if v['aad']:
            operations.append('bad_aad')
        for operation in operations:
            seal = operation == 'encrypt'
            source, result = ('plaintext', 'ciphertext') if seal else ('ciphertext', 'plaintext')
            digest = bytearray(v['tag'][:count])
            payload = bytearray(v[source])
            associated = bytearray(v['aad'])
            if operation == 'bad_tag':
                digest[index % count] ^= 1
            elif operation == 'bad_ciphertext':
                payload[-1] ^= 1
            elif operation == 'bad_aad':
                associated[0] ^= 1
            cpu.mem_write(aad + shift, bytes(associated))
            cpu.mem_write(tag + shift - 2, b'OK' + (bytes(count) if seal else digest) + b'OK')
            cpu.mem_write(dst - 2, b'OK' + b'\xa5' * size + b'OK')
            cpu.mem_write(src, bytes(payload))
            name = 'wc_AesGcmEncrypt' if seal else 'wc_AesGcmDecrypt'
            status, _ = machine.invoke(name, args, False)
            assert cpu.mem_read(tag + shift - 2, count + 4) == b'OK' + digest + b'OK'
            assert cpu.mem_read(dst - 2, 2) == cpu.mem_read(dst + size, 2) == b'OK'
            if operation.startswith('bad_'):
                assert status == (-180 & 65535)  # AES_GCM_AUTH_E
            else:
                assert status == 0 and cpu.mem_read(dst, size) == v[result], (index, operation)
        machine.invoke('wc_AesFree', (aes,), False)
    return len(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('--baseline', type=Path)
    args = parser.parse_args()
    for name, path in [('baseline', args.baseline), ('candidate', args.elf)]:
        if not path:
            continue
        machine = M68k(path, args.nm)
        cases, traces = check_products(machine, name == 'baseline')
        print(f'{name}: {cases} GHASH products passed, {traces} distinct traces over 16 inputs')
        print(f'{name}: instructions (median, minimum, maximum) {profile(machine)}')
        if name == 'candidate':
            print(f'{records(machine)} AES-GCM records passed encryption, decryption and tampering checks')


if __name__ == '__main__':
    main()
