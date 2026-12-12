#!/usr/bin/env python3
"""Compare linked ARM TLS 1.3 AES-GCM setup and records against Node/OpenSSL."""
import argparse
import csv
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

import unicorn as uc
from unicorn import m68k_const as regs

library = next(p for p in Path(__file__).resolve().parents
               if (p / 'tests/crypto_oracle_test.py').is_file())
sys.path.insert(0, str(library / 'tests'))
from crypto_oracle_test import Arm, ERROR, LEFT, REQUEST_SIZE, SUCCESS
from p256_variable_68k_test import Agreement

word = struct.Struct('>I')
RECORD, CACHED, PREPARE = 17, 18, 24
AUTH_FAILED, AES_GCM_AUTH_E = 0x101, -180
AES_BYTES, CACHE_BYTES = 336, 756  # Linked -mshort Aes and ARM key cache.


def vectors():
    rng = random.Random(61256)
    cases = []
    for size in (16, 32, 24):
        key = rng.randbytes(size).hex()
        for length, iv_length in ((37, 12), (37, 12), (17, 8), (1024, 12)):
            cases.append(dict(key=key, nonce=rng.randbytes(iv_length).hex(),
                              aad=rng.randbytes(5).hex(), plaintext=rng.randbytes(length).hex()))
    oracle = library / 'tests/aes_oracle.mjs'
    result = json.loads(subprocess.check_output(['node', str(oracle)], input=json.dumps(cases).encode()))
    records = [{k: bytes.fromhex(v) for k, v in item.items()} for item in result]
    return [records[i:i + 4] for i in range(0, len(records), 4)]


class Gcm(Agreement):
    # Use the same addresses in both machines. Put Aes and the heap on
    # halfword boundaries, with deliberately odd key, IV and AAD addresses.
    REQUEST, AES, KEY = Arm.DATA + 2, 0x201002, 0x202001
    NONCE, AAD, TAG = 0x202101, 0x202201, 0x202301
    INPUT, OUTPUT, HEAP, STACK = 0x203000, 0x205000, 0x208002, 0x220000

    def __init__(self, build, nm, model):
        super().__init__(build / 'library-tls13.elf', nm)
        self.arm = Arm(build / 'armc0001.bin', model)
        self.cpu.mem_write(self.symbols['gArmletEntryP'], word.pack(self.arm.CODE))
        self.cpu.mem_write(self.symbols['gRequestP'], word.pack(self.REQUEST))
        self.cpu.hook_add(uc.UC_HOOK_INTR, self.trap)
        self.cpu.hook_add(uc.UC_HOOK_CODE, self.step)
        self.arm.machine.hook_add(uc.UC_HOOK_CODE, self.native_step)
        self.prepare = 'gAesGcmPrepareEnabled' in self.symbols
        self.caches = set()

    def step(self, *args):
        self.guest += 1

    def native_step(self, *args):
        self.native += 1

    def allocate(self, cpu, *args):
        length = self.stack_argument()
        self.nalloc += 1
        if length == CACHE_BYTES + 3:
            if self.mode == 'oom':
                cpu.reg_write(regs.UC_M68K_REG_A0, 0)
                cpu.reg_write(regs.UC_M68K_REG_D0, 0)
                return
            self.caches.add(self.top)
            cpu.mem_write(self.top, b'\xa5' * length)
        super().allocate(cpu, *args)

    def release(self, cpu, *args):
        address = self.stack_argument()
        if address in self.caches:
            assert cpu.mem_read(address, CACHE_BYTES + 3) == bytes(CACHE_BYTES + 3)
            self.caches.remove(address)
        super().release(cpu, *args)

    def trap(self, cpu, number, data):
        pc = cpu.reg_read(regs.UC_M68K_REG_PC)
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        trap, selector = struct.unpack('>HH', cpu.mem_read(pc, 4))
        assert number == 47 and trap == 0x4e4f, (number, hex(pc), hex(trap), hex(selector))
        a, b, c = struct.unpack('>III', cpu.mem_read(sp, 12))
        status = 0
        if selector == 0xa026:  # MemMove
            if c:
                cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
        elif selector == 0xa027:  # MemSet
            if b:
                cpu.mem_write(a, bytes([c >> 24]) * b)
        elif selector == 0xa2d7:  # MemCmp, for the linked known-answer tests
            left, right = cpu.mem_read(a, c), cpu.mem_read(b, c)
            status = ((left > right) - (left < right)) & 65535
        elif selector == 0xa45a:  # PceNativeCall
            assert (a, b) == (self.arm.CODE, self.REQUEST)
            req = cpu.mem_read(b, REQUEST_SIZE)
            cmd = req[3]
            assert cmd in (RECORD, CACHED, PREPARE)
            self.calls.append(cmd)
            if cmd == CACHED:
                self.init = req[LEFT + 1]
            # Transfer the complete shared range including cache and canaries.
            base, span = Arm.DATA, self.top - Arm.DATA + 4
            machine = self.arm.machine
            machine.mem_write(base, bytes(cpu.mem_read(base, span)))
            if cmd == PREPARE and self.mode == 'rejected':
                # A failed trap can leave the raw key in the request.
                status = ERROR
            else:
                status = self.arm.invoke(req, self.REQUEST - base)
                assert status == (AUTH_FAILED if self.bad_tag else SUCCESS), (cmd, status)
                cpu.mem_write(base, bytes(machine.mem_read(base, span)))
                if cmd == PREPARE and self.mode == 'failed':
                    # Return an error after native code has written secrets.
                    status = ERROR
        else:
            raise AssertionError(hex(selector))
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def call(self, function, args, expected=0):
        # Include the RTS of each heap hook, exclude Palm OS trap implementations.
        self.guest = self.native = self.nalloc = 0
        self.calls, self.init = [], 0
        status, _ = self.invoke(function, args, False)
        if expected is not None:
            assert status == (expected & 65535), (function, status, self.mode)
        for address, size in ((self.AES, AES_BYTES), (self.REQUEST, REQUEST_SIZE)):
            assert self.cpu.mem_read(address - 2, 2) == self.cpu.mem_read(address + size, 2) == b'OK'
        return dict(guest=self.guest, native=self.native, calls=len(self.calls),
                    prepares=self.calls.count(PREPARE), cache_init=self.init, allocations=self.nalloc)

    def start(self, mode='enabled'):
        assert not self.allocations and not self.caches
        self.mode = mode
        self.bad_tag = False
        for flag in ('gArmletChecked', 'gArmletEnabled', 'gAesGcmPrepareEnabled'):
            if flag in self.symbols:
                enabled = flag == 'gArmletChecked' or (mode != 'disabled' and
                          (flag != 'gAesGcmPrepareEnabled' or mode != 'unqualified'))
                self.cpu.mem_write(self.symbols[flag], bytes([enabled]))
        self.cpu.mem_write(self.REQUEST - 2, b'OK' + bytes(REQUEST_SIZE) + b'OK')
        self.cpu.mem_write(self.AES - 2, b'OK' + b'\xa5' * AES_BYTES + b'OK')
        self.call('wc_AesInit', struct.pack('>IIh', self.AES, 0, -2))

    def qualify(self, wide, mode):
        self.start(mode)
        self.call('RunAesGcmPrepareKnownAnswer', bytes([wide, 0]), None)
        ok = self.cpu.reg_read(regs.UC_M68K_REG_D0) & 255
        assert ok == (mode == 'enabled'), ('known-answer test', wide, mode)
        assert self.calls == [PREPARE]
        assert self.cpu.mem_read(self.REQUEST, REQUEST_SIZE) == bytes(REQUEST_SIZE)
        self.close()

    def setup(self, key):
        self.cpu.mem_write(self.KEY - 2, b'OK' + key + b'OK')
        counts = self.call('wc_AesGcmSetKey', (self.AES, self.KEY, len(key)))
        assert self.cpu.mem_read(self.KEY - 2, len(key) + 4) == b'OK' + key + b'OK'
        native = self.prepare and len(key) != 24 and self.mode in ('enabled', 'failed', 'rejected')
        assert self.calls == ([PREPARE] if native else []), (self.calls, self.mode)
        if native:
            assert self.cpu.mem_read(self.REQUEST, REQUEST_SIZE) == bytes(REQUEST_SIZE)
        return counts, bytes(self.cpu.mem_read(self.AES, AES_BYTES))

    def record(self, v, decrypt, native=True, bad_tag=False):
        src, dst = (v['ciphertext'], v['plaintext']) if decrypt else (v['plaintext'], v['ciphertext'])
        iv, tag, aad = v['nonce'], v['tag'], v['aad']
        if bad_tag:
            assert decrypt and native
            tag = bytes([tag[0] ^ 1]) + tag[1:]
            dst = b'\xa5' * len(dst)  # Never release plaintext on a failed open.
        for addr, value in ((self.INPUT, src), (self.OUTPUT, b'\xa5' * len(dst)),
                            (self.NONCE, iv), (self.AAD, aad), (self.TAG, tag if decrypt else bytes(16))):
            self.cpu.mem_write(addr - 2, b'OK' + value + b'OK')
        func = 'wc_AesGcmDecrypt' if decrypt else 'wc_AesGcmEncrypt'
        self.bad_tag = bad_tag
        counts = self.call(func, (self.AES, self.OUTPUT, self.INPUT, len(src), self.NONCE, len(iv),
                                  self.TAG, len(tag), self.AAD, len(aad)), AES_GCM_AUTH_E if bad_tag else 0)
        self.bad_tag = False
        for addr, value in ((self.INPUT, src), (self.OUTPUT, dst), (self.NONCE, iv),
                            (self.AAD, aad), (self.TAG, tag)):
            assert self.cpu.mem_read(addr - 2, len(value) + 4) == b'OK' + value + b'OK', (
                func, self.mode, hex(addr), len(v['key']), len(iv))
        assert bool(self.calls) == native, (self.mode, self.calls)
        if native:
            assert self.calls in ([CACHED], [RECORD])
            assert self.cpu.mem_read(self.REQUEST + LEFT + 4, 32) == bytes(32)
        return counts

    def close(self):
        self.call('wc_AesFree', (self.AES,), None)
        assert not self.caches and not self.allocations
        assert self.cpu.mem_read(self.AES, AES_BYTES) == bytes(AES_BYTES)
        assert self.cpu.mem_read(self.symbols['gAesKeys'], 168) == bytes(168)


def compare(args):
    cases = vectors()
    writer = None
    states, reference = {}, {}
    checks = 0
    for model in ('pxa255', 'pxa270'):
        for name, build in (('baseline', args.baseline), ('candidate', args.candidate)):
            probe = Gcm(build, args.nm, model)
            assert probe.prepare == (name == 'candidate'), ('unexpected preparation support', name)
            if probe.prepare:
                for wide in (False, True):
                    for mode in ('enabled', 'failed', 'rejected'):
                        probe.qualify(wide, mode)
                        checks += 1
            for first, second, short_iv, bulk in cases:
                key = first['key']
                bits = len(key) * 8
                probe.start('disabled')
                _, state = probe.setup(key)
                assert states.setdefault(bits, state) == state
                probe.record(first, False, False)
                probe.close()
                checks += 1
                if bits == 192:
                    probe.start()
                    assert probe.setup(key)[1] == state
                    probe.record(second, True, False)
                    probe.close()
                    checks += 1
                    continue
                for decrypt in (False, True):
                    probe.start()
                    setup, actual = probe.setup(key)
                    assert actual == state, (model, name, bits, 'Aes')
                    steps = [('setup', 0, setup)]
                    for stage, vector in (('first', first), ('cached', second), ('bulk', bulk)):
                        counts = probe.record(vector, decrypt)
                        assert probe.calls == [CACHED]
                        assert counts['cache_init'] == (stage == 'first' and not probe.prepare)
                        steps.append((stage, len(vector['plaintext']), counts))
                    for stage, length, counts in steps:
                        direction = 'open' if decrypt else 'seal'
                        key_id = (name, bits, direction, stage)
                        assert counts == reference.setdefault(key_id, counts)
                        row = dict(model=model, build=name, bits=bits, direction=direction,
                                   operation=stage, record_bytes=length, **counts)
                        if writer is None:
                            writer = csv.DictWriter(sys.stdout, list(row), lineterminator='\n')
                            writer.writeheader()
                        writer.writerow(row)
                    probe.record(short_iv, decrypt, False)
                    probe.call('PalmTlsArmletDisable', (), None)
                    assert not probe.caches
                    probe.record(first, decrypt, False)
                    probe.close()
                    checks += 2
                probe.start()
                probe.setup(key)
                probe.record(first, True, bad_tag=True)
                assert probe.record(second, True)['cache_init'] == 0
                probe.close()
                checks += 1
                for mode in ('oom', 'unqualified', 'failed', 'rejected'):
                    if mode != 'oom' and not probe.prepare:
                        continue
                    probe.start(mode)
                    assert probe.setup(key)[1] == state
                    probe.record(first, False)
                    probe.record(second, True)
                    probe.close()
                    checks += 1
            # Reinstall on a live object, including a narrower key after AES-256.
            probe.start()
            for index in (1, 0, 2):
                item = cases[index][0]
                key = item['key']
                actual = probe.setup(key)[1]
                if probe.prepare and len(key) != 24:
                    assert actual == states[len(key) * 8]
                probe.record(item, True, len(key) != 24)
                checks += 1
            probe.close()
    print(f'Passed {2 * len(reference)} measured operations and {checks} controls.', file=sys.stderr)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    compare(parser.parse_args())
