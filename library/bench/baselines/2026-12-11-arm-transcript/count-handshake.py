#!/usr/bin/env python3
"""Compare linked TLS 1.3 transcript operations, guest allocations and ARM work."""
import argparse
import csv
import hashlib
import hmac
import struct
import sys
from collections import Counter
from pathlib import Path

import unicorn as uc
from unicorn import m68k_const as regs

library = next(p for p in Path(__file__).resolve().parents
               if (p / 'tests/crypto_oracle_test.py').is_file())
sys.path.insert(0, str(library / 'tests'))
from crypto_oracle_test import Arm, ERROR, OUTPUT, REQUEST_SIZE, SUCCESS
from p256_variable_68k_test import Agreement

word = struct.Struct('>I')
TRANSFORMS, HMACS = (2, 14), (15, 19)
FLAGS = ('gArmletEnabled', 'gSha512Enabled', 'gHmacSha256Enabled', 'gHmacSha384Enabled')
PROTOCOL = b'tls13 '


class Handshake(Agreement):
    SSL, HASHES, INPUT, REQUEST = 0x101000, 0x102000, 0x103001, 0x106800
    KEY, LENGTH, PREFIX, LABEL, CONTEXT = 0x104001, 0x104100, 0x104200, 0x104300, 0x104400

    def __init__(self, build, nm, model):
        super().__init__(build / 'library-tls13.elf', nm)
        self.arm = Arm(build / 'armc0001.bin', model)
        self.cpu.mem_write(self.symbols['gArmletEntryP'], word.pack(self.arm.CODE))
        self.cpu.mem_write(self.symbols['gRequestP'], word.pack(self.REQUEST))
        self.cpu.hook_add(uc.UC_HOOK_INTR, self.trap)
        self.cpu.hook_add(uc.UC_HOOK_CODE, self.step)
        self.arm.machine.hook_add(uc.UC_HOOK_CODE, self.native_step)
        self.reset('enabled')

    def reset(self, mode):
        assert not self.allocations
        for flag in FLAGS:
            self.cpu.mem_write(self.symbols[flag], bytes([mode != 'disabled']))
        self.mode = mode
        self.guest = self.native = self.nalloc = self.peak = 0
        self.calls = Counter()
        self.live = {}

    def allocate(self, cpu, *args):
        self.nalloc += 1
        self.live[self.top] = self.stack_argument()
        self.peak = max(self.peak, sum(self.live.values()))
        super().allocate(cpu, *args)

    def release(self, cpu, *args):
        self.live.pop(self.stack_argument(), None)
        super().release(cpu, *args)

    # Count the linked guest code (including the RTS for each test heap
    # hook), excluding the Palm OS implementations behind the trap boundary.
    def step(self, *args):
        self.guest += 1

    def native_step(self, *args):
        self.native += 1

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
            assert c >> 24 == 0 and self.REQUEST <= a <= self.REQUEST + REQUEST_SIZE - b
            if b:
                cpu.mem_write(a, bytes(b))
        elif selector == 0xa45a:  # PceNativeCall
            assert (a, b) == (self.arm.CODE, self.REQUEST)
            req = cpu.mem_read(b, REQUEST_SIZE)
            cmd = req[3]
            assert cmd in TRANSFORMS + HMACS and self.mode != 'disabled'
            self.calls[cmd] += 1
            if self.mode == 'failed':
                # A rejected command must not commit any part of its output.
                cpu.mem_write(b + OUTPUT, b'\xee' * (64 if cmd == 14 else 48 if cmd == 19 else 32))
                status = ERROR
            else:
                status = self.arm.invoke(req)
                assert status == SUCCESS, (status, cmd)
                cpu.mem_write(b, bytes(req))
        else:
            raise AssertionError(hex(selector))
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def call(self, name, args):
        status, _ = self.invoke(name, args, False)
        assert status == 0 and not self.live and not self.allocations, (name, status, self.live)

    def prepare(self, bits, transcript):
        self.reset('enabled')
        self.bits = bits
        self.alg = f'sha{bits}'
        self.key = hashlib.new(self.alg, b'test key').digest()
        self.digest = hashlib.new(self.alg, transcript).digest()
        # Linked -mshort WOLFSSL offsets in BuildTls13HandshakeHmac:
        # hsHashes, specs.mac_algorithm, specs.hash_size and devId.
        self.cpu.mem_write(self.SSL + 126, word.pack(self.HASHES))
        self.cpu.mem_write(self.SSL + 423, b'\x04')  # TLS 1.3 version.minor
        self.cpu.mem_write(self.SSL + 436, bytes([4 if bits == 256 else 5]))
        self.cpu.mem_write(self.SSL + 439, bytes([len(self.digest)]))
        self.cpu.mem_write(self.SSL + 986, struct.pack('>h', -2))  # INVALID_DEVID
        self.state = self.HASHES + (0 if bits == 256 else 112)
        self.cpu.mem_write(self.HASHES, bytes(512))
        self.cpu.mem_write(self.KEY, self.key)
        if transcript:
            self.cpu.mem_write(self.INPUT, transcript)
        self.call(f'wc_InitSha{bits}', (self.state,))
        # Split the input to exercise both partial and complete blocks.
        split = min(17, len(transcript))
        if split:
            self.call(f'wc_Sha{bits}Update', (self.state, self.INPUT, split))
        self.call(f'wc_Sha{bits}Update', (self.state, self.INPUT + split, len(transcript) - split))
        self.snapshot = self.cpu.mem_read(self.HASHES, 512)
        self.ssl = self.cpu.mem_read(self.SSL, 1024)

    def measure(self, op, mode='enabled', sized=True):
        self.reset(mode)
        length = len(self.digest)
        self.cpu.mem_write(self.REQUEST - 2, b'OK' + bytes(REQUEST_SIZE) + b'OK')
        self.cpu.mem_write(self.LENGTH, b'OKOK')
        self.cpu.mem_write(self.OUTPUT - 2, b'OK' + b'\xa5' * length + b'OK')
        if op == 'snapshot':
            self.call(f'wc_Sha{self.bits}GetHash', (self.state, self.OUTPUT))
            expected = self.digest
        elif op == 'finished':
            self.call('BuildTls13HandshakeHmac',
                      (self.SSL, self.KEY, self.OUTPUT, self.LENGTH if sized else 0))
            expected = hmac.digest(self.key, self.digest, self.alg)
        else:
            label, context, size = {
                'derived': (b'derived', self.digest, length),
                'traffic': (b'c hs traffic', self.digest, length),
                'key': (b'key', b'', 16 if self.bits == 256 else 32),
                'iv': (b'iv', b'', 12),
            }[op]
            self.cpu.mem_write(self.PREFIX, PROTOCOL)
            self.cpu.mem_write(self.LABEL, label)
            if context:
                self.cpu.mem_write(self.CONTEXT, context)
            if op == 'derived':
                # The linked specialization fixes outputLen=-1, msg=NULL and msgLen=0.
                self.call('DeriveKeyMsg.constprop.0', struct.pack(
                    '>5Ih', self.SSL, self.OUTPUT, self.KEY, self.LABEL, len(label),
                    4 if self.bits == 256 else 5))
            else:
                self.call('wc_Tls13_HKDF_Expand_Label_ex', struct.pack(
                    '>10IhIh', self.OUTPUT, size, self.KEY, length, self.PREFIX, len(PROTOCOL),
                    self.LABEL, len(label), self.CONTEXT if context else 0, len(context),
                    6 if self.bits == 256 else 7, 0, -2))
            info = struct.pack('>HB', size, len(PROTOCOL + label)) + PROTOCOL + label
            info += bytes([len(context)]) + context + b'\x01'
            expected = hmac.digest(self.key, info, self.alg)[:size]
            assert self.cpu.mem_read(self.PREFIX, len(PROTOCOL)) == PROTOCOL
            assert self.cpu.mem_read(self.LABEL, len(label)) == label
            if context:
                assert self.cpu.mem_read(self.CONTEXT, len(context)) == context
        assert self.cpu.mem_read(self.LENGTH, 4) == (
            word.pack(length) if op == 'finished' and sized else b'OKOK')
        assert self.cpu.mem_read(self.OUTPUT - 2, length + 4) == (
            b'OK' + expected + b'\xa5' * (length - len(expected)) + b'OK'), (op, mode, self.bits)
        assert self.cpu.mem_read(self.REQUEST - 2, 2) == b'OK'
        assert self.cpu.mem_read(self.REQUEST + REQUEST_SIZE, 2) == b'OK'
        assert self.cpu.mem_read(self.KEY, length) == self.key
        assert self.cpu.mem_read(self.HASHES, 512) == self.snapshot
        assert self.cpu.mem_read(self.SSL, 1024) == self.ssl
        assert bool(self.calls) == (mode != 'disabled')
        return dict(guest=self.guest, native=self.native, calls=sum(self.calls.values()),
                    transforms=sum(self.calls[n] for n in TRANSFORMS),
                    hmacs=sum(self.calls[n] for n in HMACS),
                    allocations=self.nalloc, peak_bytes=self.peak)


def compare(args):
    writer = None
    reference = {}
    controls = 0
    for model in ('pxa255', 'pxa270'):
        for name, build in (('baseline', args.baseline), ('candidate', args.candidate)):
            probe = Handshake(build, args.nm, model)
            for bits in (256, 384):
                block = hashlib.new(f'sha{bits}').block_size
                threshold = block - block // 8
                # Check both sides of the padding boundary and a complete block.
                lengths = (0, block + threshold - 1, block + threshold, 2 * block - 1, 2 * block, 301)
                for n in lengths:
                    probe.prepare(bits, bytes((23 + i * 7) % 256 for i in range(n)))
                    ops = ['snapshot', 'finished'] if n else ['derived']
                    if n == 301:
                        ops += ['traffic', 'key', 'iv']
                    for op in ops:
                        counts = probe.measure(op)
                        assert counts == reference.setdefault((name, bits, n, op), counts)
                        row = dict(model=model, build=name, sha=bits, transcript_bytes=n,
                                   operation=op, **counts)
                        if writer is None:
                            writer = csv.DictWriter(sys.stdout, list(row), lineterminator='\n')
                            writer.writeheader()
                        writer.writerow(row)
                        if n in (0, 301):
                            for mode in ('disabled', 'failed'):
                                probe.measure(op, mode, sized=False)
                                controls += 1
                            if op == 'finished':
                                probe.measure(op, sized=False)
                                controls += 1
    print(f'Passed {2 * len(reference)} measured operations and {controls} controls.', file=sys.stderr)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    compare(parser.parse_args())
