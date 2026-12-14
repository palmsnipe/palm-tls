#!/usr/bin/env python3
"""Count linked trust-anchor decoding instructions in the ARM TLS 1.3 guest."""
import argparse
import base64
import bisect
import csv
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

import unicorn as uc
from unicorn import m68k_const as regs

library = next(p for p in Path(__file__).resolve().parents
               if (p / 'tests/crypto_oracle_test.py').is_file())
sys.path.insert(0, str(library / 'tests'))
from crypto_oracle_test import Arm, SUCCESS, REQUEST_SIZE
from p256_variable_68k_test import Agreement

CA_TYPE, VERIFY = 6, 1
BEGIN, END = b'-----BEGIN CERTIFICATE-----', b'-----END CERTIFICATE-----'
word = struct.Struct('>I')


class Decode(Agreement):
    INPUT, CERT, CLOCK, REQUEST, CM = 0x101000, 0x104000, 0x105000, 0x106800, 0x107000
    arm_class = Arm
    normalize_heap = True

    def __init__(self, build, nm, model):
        elf = build / 'library-tls13.elf'
        if not elf.exists():
            elf = build / 'arm/library-tls13.elf'
        super().__init__(elf, nm)
        self.arm = self.arm_class(build / 'armc0001.bin', model)
        self.cpu.mem_write(self.symbols['gArmletEntryP'], word.pack(self.arm.CODE))
        self.cpu.mem_write(self.symbols['gRequestP'], word.pack(self.REQUEST))
        self.cpu.mem_write(self.symbols['TrustClockP'], word.pack(self.CLOCK))
        # 2026-01-01 UTC, after the first time conversion during bundle import.
        self.cpu.mem_write(self.CLOCK, struct.pack('>QQ9H', 1767225600, 1767225600,
                                                  0, 0, 0, 1, 0, 126, 4, 0, 0))
        # Local functions with the same name can occur at several addresses.
        symbols = subprocess.check_output([str(nm), str(elf)], text=True)
        self.names = {}
        for line in symbols.splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[1] in ('t', 'T'):
                self.names[int(fields[0], 16)] = fields[2]
        self.lengths = {}
        self.starts = sorted(self.names)
        self.pc = Counter()
        self.calls = Counter()
        self.native = 0
        self.cpu.hook_add(uc.UC_HOOK_INTR, self.trap)
        self.cpu.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.input_access,
                          begin=self.INPUT - 32, end=self.CERT - 32)
        self.hooks = [self.cpu.hook_add(uc.UC_HOOK_CODE, self.step),
                      self.arm.machine.hook_add(uc.UC_HOOK_CODE, self.native_step)]

    def input_access(self, cpu, kind, address, size, value, data):
        assert kind == uc.UC_MEM_READ and self.start <= address <= self.end - size, (
            'DER access', hex(address), size, hex(self.start), hex(self.end),
            hex(cpu.reg_read(regs.UC_M68K_REG_PC)))

    def disable_counts(self):
        for cpu, hook in zip((self.cpu, self.arm.machine), self.hooks):
            cpu.hook_del(hook)
            cpu.ctl_flush_tb()

    def allocate(self, cpu, *args):
        size = self.stack_argument()
        if size == self.fail_size:
            self.failed = True
            cpu.reg_write(regs.UC_M68K_REG_A0, 0)
            return
        self.lengths[self.top] = size
        super().allocate(cpu, *args)

    def step(self, cpu, addr, size, data):
        self.pc[addr] += 1

    def native_step(self, *args):
        self.native += 1

    def call_armlet(self, req):
        cmd = req[3]
        assert cmd == 2  # SHA-256 transform
        self.calls[cmd] += 1
        if self.fail_native:
            return 0xffffffff
        status = self.arm.invoke(req)
        assert status == SUCCESS, (status, cmd)
        return status

    def trap(self, cpu, number, data):
        pc = cpu.reg_read(regs.UC_M68K_REG_PC)
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        trap, selector = struct.unpack('>HH', cpu.mem_read(pc, 4))
        assert number == 47 and trap == 0x4e4f, (number, hex(pc), hex(trap), hex(selector))
        a, b, c = struct.unpack('>III', cpu.mem_read(sp, 12))
        status = 0
        if selector == 0xa026:  # MemMove
            if self.INPUT - 32 <= b < self.CERT - 32:
                assert self.start <= b <= self.end - c
            assert a + c <= self.INPUT - 32 or a >= self.CERT - 32
            cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
        elif selector == 0xa027:  # MemSet, only zero padding is expected
            assert c >> 24 == 0 and a + b <= self.REQUEST + REQUEST_SIZE and a >= self.REQUEST
            cpu.mem_write(a, bytes(b))
        elif selector == 0xa45a:  # PceNativeCall
            assert (a, b) == (self.arm.CODE, self.REQUEST)
            req = cpu.mem_read(b, REQUEST_SIZE)
            status = self.call_armlet(req)
            cpu.mem_write(b, bytes(req))
        else:
            raise AssertionError(hex(selector))
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def run(self, der, skew=0, enabled=True, fail_native=False, fail_size=None):
        self.fail_size, self.failed = fail_size, False
        self.fail_native = fail_native
        self.cpu.mem_write(self.symbols['gArmletEnabled'], bytes([enabled]))
        ptr = self.start = self.INPUT + skew
        self.end = ptr + len(der)
        assert len(der) <= self.CERT - ptr - 64
        self.cpu.mem_write(ptr - 2, b'OK' + der + b'OK')
        self.cpu.mem_write(self.CERT - 2, b'OK' + b'\xa5' * 1248 + b'OK')
        self.invoke('InitDecodedCert', (self.CERT, ptr, len(der), 0), False)
        self.pc.clear()
        self.calls.clear()
        self.native = 0
        args = struct.pack('>IHHI', self.CERT, CA_TYPE, VERIFY, self.CM)
        result, _ = self.invoke('ParseCert', args, False)
        by_func = Counter()
        for addr, count in self.pc.items():
            start = self.starts[bisect.bisect_right(self.starts, addr) - 1]
            by_func[self.names[start]] += count
        metrics = Counter(guest=sum(by_func.values()), native=self.native,
                          calls=sum(self.calls.values()), items=by_func['GetASN_Items'],
                          length=by_func['GetLength_ex'], memset=by_func['memset'],
                          memcpy=by_func['memcpy'], memcmp=by_func['memcmp'],
                          oid=by_func['wc_oid_sum'], zero=by_func['ForceZero'])
        assert self.cpu.mem_read(ptr - 2, len(der) + 4) == b'OK' + der + b'OK'
        cert = bytes(self.cpu.mem_read(self.CERT - 2, 1252))
        assert cert[:2] == cert[-2:] == b'OK'
        owned = tuple((p, bytes(self.cpu.mem_read(p, self.lengths[p])))
                      for p in sorted(self.allocations))
        if result == 0 and self.normalize_heap:
            # This linked DecodedCert has publicKey and subjectCN at 0 and
            # 132. Temporary allocation counts affect only the heap addresses.
            # Keep each allocation's identity and full contents in the comparison.
            adjusted = bytearray(cert)
            positions = {p: i for i, (p, _) in enumerate(owned)}
            referenced = set()
            for offset in (2, 134):  # skip leading guard bytes
                p = word.unpack_from(cert, offset)[0]
                if p in positions:
                    word.pack_into(adjusted, offset, 0xf0000000 + positions[p])
                    referenced.add(p)
            assert referenced == set(positions)
            cert, owned = bytes(adjusted), tuple(contents for p, contents in owned)
        if not enabled:
            assert not self.calls
        if self.fail_native:
            assert self.calls
        if self.fail_size:
            assert self.failed
        self.invoke('FreeDecodedCert', (self.CERT,), False)
        assert not self.allocations
        return (result, cert, owned), metrics


def read_roots(path):
    pem = path.read_bytes()
    blocks = re.findall(BEGIN + rb'.*?' + END + rb'[\r\n]*', pem, re.S)
    assert blocks and b''.join(blocks) == pem
    return [base64.b64decode(b''.join(block.splitlines()[1:-1]), validate=True)
            for block in blocks]


def replace_spki(der, p, key):
    # The generated P-256 fixtures use two-byte content lengths for both
    # outer sequences and a 91-byte SubjectPublicKeyInfo.
    assert der.startswith(b'\x30\x82') and der[4:6] == b'\x30\x82'
    data = bytearray(der[:p] + key + der[p + 91:])
    for offset in (2, 6):
        size = int.from_bytes(der[offset:offset + 2], 'big') + len(key) - 91
        data[offset:offset + 2] = size.to_bytes(2, 'big')
    return bytes(data)


def controls(der):
    # Test each possible truncation, including the empty input.
    for i in range(len(der)):
        yield der[:i]
    # Exercise the encoded lengths, tags and data with the surrounding
    # certificate still in place. Some mutations yield valid certificates.
    for i, old in enumerate(der):
        yield der[:i] + bytes([old ^ 128]) + der[i + 1:]
    # Tag, length and construction variations in a P-256 SubjectPublicKeyInfo.
    key = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')
    p = der.find(key)
    if p >= 0:
        for i in range(len(key)):
            for replacement in (0, 1, 2, 3, 4, 5, 6, 8, 0x10, 0x30, 0x7f, 0x80, 0x81, 0x82, 0xff):
                if replacement != key[i]:
                    yield der[:p + i] + bytes([replacement]) + der[p + i + 1:]
        for i in (6, 15):
            # Keep the OID sum constant while changing its bytes.
            j = p + i
            yield der[:j] + bytes([der[j] + 1, der[j + 1] - 1]) + der[j + 2:]

        # Exercise the fallback for nonstandard algorithm parameters.
        oid, curve, bits = der[p + 4:p + 13], der[p + 13:p + 23], der[p + 23:p + 91]
        for params in (b'', b'\x05\0', b'\x30\0', curve * 2, b'\x05\0' + curve,
                       curve + b'\x05\0', b'\x06\x05\x2b\x81\x04\x00\x22',
                       b'\x06\x81\x08' + curve[2:]):
            algo = bytes((0x30, len(oid + params))) + oid + params
            spki = bytes((0x30, len(algo + bits))) + algo + bits
            yield replace_spki(der, p, spki)
        # Vary bit-string size and trailing bytes independently.
        algo = der[p + 2:p + 23]
        for changed in (b'\x03\x00', b'\x03\x01\x00', bits + b'\0',
                        b'\x03\x81' + bits[1:], bits + b'\x05\0'):
            spki = bytes((0x30, len(algo + changed))) + algo + changed
            yield replace_spki(der, p, spki)


def compare(args, decoder=Decode):
    bundles = [read_roots(path) for path in args.trust]
    writer = None
    reference = {}
    for model in ('pxa255', 'pxa270'):
        before = decoder(args.baseline, args.nm, model)
        after = decoder(args.candidate, args.nm, model)
        for index, bundle in enumerate(bundles):
            stats = (Counter(), Counter())
            for der in bundle:
                expected, a = before.run(der)
                got, b = after.run(der)
                assert expected[0] == 0 and got == expected, (index, model, len(der))
                stats[0].update(a)
                stats[1].update(b)
            for build, metrics in zip(('baseline', 'candidate'), stats):
                assert metrics == reference.setdefault((index, build), metrics)
                row = dict(bundle=index + 1, roots=len(bundle), der_bytes=sum(map(len, bundle)),
                           model=model, build=build, **metrics)
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, list(row), lineterminator='\n')
                    writer.writeheader()
                writer.writerow(row)
        if model == 'pxa255':  # guest control paths are shared across the ARM CPUs
            before.disable_counts()
            after.disable_counts()
            outcomes = Counter()
            for i, bundle in enumerate(bundles):
                for skew in range(4):
                    for enabled in (False, True):
                        expected, _ = before.run(bundle[0], skew, enabled)
                        got, _ = after.run(bundle[0], skew, enabled)
                        assert expected[0] == 0 and got == expected
                expected, _ = before.run(bundle[0])
                got, _ = after.run(bundle[0], fail_native=True)
                assert got == expected, ('native failure', i, expected[0], got[0])
                # Refuse the allocation of an owned ECC key or common name
                # and check that FreeDecodedCert still frees earlier allocations.
                for allocation in expected[2]:
                    size = len(allocation)
                    for machine in (before, after):
                        failed, _ = machine.run(bundle[0], fail_size=size)
                        assert failed[0] == (-125 & 0xffff)  # MEMORY_E
                for date, replacement, error in ((b'200101000000Z', b'300101000000Z', -150),
                                                 (b'400101000000Z', b'210101000000Z', -151)):
                    assert date in bundle[0]
                    sample = bundle[0].replace(date, replacement, 1)
                    expected, _ = before.run(sample)
                    got, _ = after.run(sample)
                    assert got[0] == expected[0] == (error & 0xffff)
                for j, case in enumerate(controls(bundle[0])):
                    expected, _ = before.run(case, j % 4)
                    got, _ = after.run(case, j % 4)
                    if j < len(bundle[0]):
                        assert expected[0] != 0, ('accepted truncation', i, j)
                    assert got[0] == expected[0], (i, j, got[0], expected[0])
                    if not got[0]:
                        assert got == expected, (i, j)
                    outcomes[bool(got[0])] += 1
            print(f"Matched {outcomes[True]} rejected and {outcomes[False]} accepted controls.",
                  file=sys.stderr)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('trust', type=Path, nargs='+',
                        help='Benchmark PEM bundles dated 2020-01-01 to 2040-01-01')
    compare(parser.parse_args())
