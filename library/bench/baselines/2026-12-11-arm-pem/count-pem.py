#!/usr/bin/env python3
"""Count linked TLS 1.3 PemToDer instructions and native calls for CA bundles."""
import argparse
import base64
import csv
import re
import struct
import sys
from collections import Counter
from pathlib import Path

import unicorn as uc
from unicorn import m68k_const as regs

library = next(p for p in Path(__file__).resolve().parents
               if (p / 'tests/crypto_oracle_test.py').is_file())
sys.path.insert(0, str(library / 'tests'))
from crypto_oracle_test import Arm, ERROR, LEFT, OUTPUT, REQUEST_SIZE
from p256_variable_68k_test import Agreement

CA_TYPE, BUFFER_E = 6, -132
B64, SCAN = 16, 22
BEGIN, END = b'-----BEGIN CERTIFICATE-----', b'-----END CERTIFICATE-----'
word = struct.Struct('>I')


class Native(Arm):
    # Leave the linked 68K test heap at the same addresses on both CPUs.
    CODE = 0x500000


class Pem(Agreement):
    INPUT, INFO, DER, REQUEST = 0x101000, 0x106000, 0x106004, 0x106800

    def __init__(self, build, nm, model):
        super().__init__(build / 'library-tls13.elf', nm)
        self.arm = Native(build / 'armc0001.bin', model)
        self.has_scan = 'PalmTlsArmletPemPrefix' in self.symbols
        self.arm.machine.mem_map(self.STOP, 0x10000)
        self.cpu.mem_write(self.symbols['gArmletEntryP'], word.pack(self.arm.CODE))
        self.cpu.mem_write(self.symbols['gRequestP'], word.pack(self.REQUEST))
        self.cpu.hook_add(uc.UC_HOOK_INTR, self.trap)
        self.cpu.hook_add(uc.UC_HOOK_CODE, self.step)
        self.arm.machine.hook_add(uc.UC_HOOK_CODE, self.native_step)
        self.arm.machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,
                                  self.access, begin=self.STOP, end=self.STOP + 0xffff)

    def step(self, *args):
        self.guest += 1

    def native_step(self, *args):
        self.native += 1

    def access(self, cpu, kind, address, size, value, data):
        start, length = self.src if kind == uc.UC_MEM_READ else self.dest
        assert start <= address and address + size <= start + length, (kind, hex(address))

    def trap(self, cpu, number, data):
        pc = cpu.reg_read(regs.UC_M68K_REG_PC)
        sp = cpu.reg_read(regs.UC_M68K_REG_A7)
        trap, selector = struct.unpack('>HH', cpu.mem_read(pc, 4))
        assert number == 47 and trap == 0x4e4f
        a, b, c = struct.unpack('>III', cpu.mem_read(sp, 12))
        status = 0
        if selector == 0xa026:  # MemMove
            assert c == 4
            cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
        elif selector == 0xa45a:  # PceNativeCall
            assert (a, b) == (self.arm.CODE, self.REQUEST)
            req = cpu.mem_read(b, REQUEST_SIZE)
            cmd = req[3]
            assert cmd in (B64, SCAN)
            self.calls[cmd] += 1
            p, n, dst, cap = struct.unpack_from('>4I', req, LEFT)
            assert self.INPUT <= p and p + n <= self.end
            self.src, self.dest = (p, n), (0, 0)
            if cmd == B64:
                assert dst == self.HEAP + 16 and dst + cap <= self.top
                self.dest = dst, cap
            before = req.copy()
            start = self.native
            status = self.arm.invoke(req)
            self.cost[cmd] += self.native - start
            raw = bytes(cpu.mem_read(p, n))
            if cmd == B64:
                size = word.unpack_from(req, OUTPUT)[0]
                assert status <= n and size <= cap
                decoded = bytes(self.arm.machine.mem_read(dst, size))
                assert decoded == base64.b64decode(b''.join(raw[:status].splitlines()), validate=True)
                cpu.mem_write(dst, decoded)
                before[OUTPUT:OUTPUT + 4] = word.pack(size)
            else:
                assert status == len(re.split(rb'[-\0]', raw, maxsplit=1)[0])
                if self.fail_scan:
                    status = ERROR  # Unsupported native command must fall back to wolfSSL.
            assert req == before
            cpu.mem_write(b, bytes(req))
        else:
            raise AssertionError(hex(selector))
        cpu.reg_write(regs.UC_M68K_REG_D0, status)
        cpu.reg_write(regs.UC_M68K_REG_PC, pc + 4)

    def run(self, data, records, enabled=True, skew=0, fail_scan=False):
        # Pass the entire remaining bundle on each call, as ProcessChainBuffer does.
        ptr = self.INPUT + skew
        self.end = ptr + len(data)
        assert self.end < self.INFO
        self.cpu.mem_write(self.symbols['gArmletEnabled'], bytes([enabled]))
        self.cpu.mem_write(ptr, data)
        self.arm.machine.mem_write(ptr, data)
        self.calls = Counter()
        self.cost = Counter()
        self.fail_scan = fail_scan
        self.guest = self.native = 0
        for block, expected in records:
            self.cpu.mem_write(self.INFO, bytes(8))
            frame = struct.pack('>IIHIIII', ptr, self.end - ptr, CA_TYPE,
                                self.DER, 0, self.INFO, 0)
            result, _ = self.invoke('PemToDer', frame, False)
            consumed, der = struct.unpack('>II', self.cpu.mem_read(self.INFO, 8))
            assert consumed == len(block), (consumed, len(block))
            assert result == (BUFFER_E & 65535 if expected is None else 0), (result, expected is None)
            if der:
                assert der == self.HEAP and der in self.allocations
                buf, heap, length, kind = struct.unpack('>IIIH', self.cpu.mem_read(der, 14))
                assert buf == der + 16 and heap == 0 and kind == CA_TYPE
            if expected is not None:
                assert der and length == len(expected) and self.cpu.mem_read(buf, length) == expected
            # FreeDer is outside the PemToDer count. WolfPalmMalloc/Free are heap stubs.
            saved = self.guest
            self.invoke('FreeDer', (self.DER,), False)
            self.guest = saved
            assert not self.allocations
            ptr += consumed
        assert ptr == self.end and self.cpu.mem_read(self.INPUT + skew, len(data)) == data
        if not enabled:
            assert not self.calls and self.native == 0
        return (self.guest, self.native, self.calls[B64], self.calls[SCAN],
                self.cost[B64], self.cost[SCAN])


def controls(machine, enabled):
    short = BEGIN + b'\nQUJD\n' + END
    machine.run(short, [(short, b'ABC')], enabled)
    assert not machine.calls
    prefix = b'QUJD' * 32
    for i, (tail, suffix) in enumerate(((b'\r\nAB==', b'\0'), (b'\n AAB=', b'\0\0'),
                                        (b'\rXAAA', None), (b'----', None), (b'\tAAA', None),
                                        (b'AA==junk', None), (b'AA==\0junk', None))):
        pem = BEGIN + b'\n' + prefix + tail + b'\n' + END + b'\n'
        expected = None if suffix is None else b'ABC' * 32 + suffix
        machine.run(pem, [(pem, expected)], enabled, i % 4)
    for tail in (END[:-1], b'xyz'):
        truncated = BEGIN + b'\n' + prefix + tail
        machine.run(truncated, [(truncated, None)], enabled)
    # Recover the next certificate at the exact offset reported after a bad body.
    bad = BEGIN + b'\n' + prefix + b'-not-a-footer\n' + END + b'\r\n'
    good = BEGIN + b'\n' + prefix + b'\n' + END
    machine.run(bad + good, [(bad, None), (good, b'ABC' * 32)], enabled)
    if enabled and machine.has_scan:
        machine.run(good, [(good, b'ABC' * 32)], fail_scan=True)
        assert machine.calls[SCAN] == 1


def compare(args, trust, out):
    blocks = re.findall(BEGIN + rb'.*?' + END + rb'[\r\n]*', trust, re.S)
    assert blocks and b''.join(blocks) == trust
    records = [(pem, base64.b64decode(b''.join(pem.splitlines()[1:-1]), validate=True))
               for pem in blocks]
    for build in ('baseline', 'candidate'):
        for model in ('pxa255', 'pxa270'):
            machine = Pem(getattr(args, build), args.nm, model)
            assert machine.has_scan == (build == 'candidate')
            for enabled in (True, False):
                result = machine.run(trust, records, enabled)
                if enabled:
                    assert result[2:4] == (len(records), len(records) if machine.has_scan else 0)
                controls(machine, enabled)
                out.writerow((build, model, 'native' if enabled else 'disabled',
                              len(records), len(trust), sum(len(der) for _, der in records), *result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('trust', type=Path, nargs='+')
    parser.add_argument('nm', type=Path)
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(('build', 'cpu', 'mode', 'anchors', 'pem_bytes', 'der_bytes',
                  'instructions_68k', 'instructions_arm', 'base64_calls', 'scan_calls',
                  'base64_instructions_arm', 'scan_instructions_arm'))
    for path in args.trust:
        compare(args, path.read_bytes(), out)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    main()
