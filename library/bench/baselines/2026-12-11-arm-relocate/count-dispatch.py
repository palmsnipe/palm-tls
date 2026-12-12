#!/usr/bin/env python3
"""Count PalmTLS resident dispatch from the packaged libr:0 jump table.

This exercises the 68000 instructions executed by PACE, excluding the
internals of OS traps, the TLS engine, and PACE itself. It does not simulate
network traffic or time. Internal offsets follow the 16-bit Palm ABI in
tls_internal.h at 757f739. The public entry point initializes the jump table.
The host and stylus cases inject a Browser control to exercise DRBG selection.
They open a modern session only when the package supplies that engine.
"""
import argparse
import csv
import struct
import sys
from collections import Counter
from pathlib import Path

import unicorn as uc
from unicorn.m68k_const import (UC_CPU_M68K_M68000, UC_M68K_REG_A0 as A0,
                                UC_M68K_REG_A7 as SP, UC_M68K_REG_D0 as D0,
                                UC_M68K_REG_PC as PC)

# SysLibTblEntry, StrLen, MemSet, MemMove and Database Manager trap selectors.
SYS_LIB, STR_LEN, MEM_SET, MEM_MOVE = 0xa0b9, 0xa0c7, 0xa027, 0xa026
FIND_DB, OPEN_DB, CLOSE_DB, FIND_RES = 0xa045, 0xa049, 0xa04a, 0xa065
CODE, ENGINE, STOP, TABLE, STATE = 0x10000, 0x20000, 0x21000, 0x22000, 0x23000
HOST, TRUST, INPUT, OUTPUT, DATA, STACK = 0x25000, 0x26000, 0x27000, 0x28000, 0x29000, 0x40000
REF, DB_ID, DB_REF = 25, 0x5812, 0x6902
# Public jump table offset in words, internal command, public result size.
ENTRY = {'open': (8, 2, 24), 'write': (9, 3, 14), 'read': (10, 4, 14),
         'close': (11, 5, 14), 'handshake': (13, 6, 24),
         'cancel': (14, 7, 14), 'profile': (16, 10, 240)}
CONTROL = (122, 1880)  # offsets within PalmTlsLibraryState
SID = (17, 23)


def pack(fmt, *values):
    return struct.pack('>' + fmt, *values)


def put(data, offset, fmt, *values):
    struct.pack_into('>' + fmt, data, offset, *values)


def resources(path):
    raw = path.read_bytes()
    count, = struct.unpack_from('>H', raw, 76)
    entries = [struct.unpack_from('>4sHI', raw, 78 + i * 10) for i in range(count)]
    ends = [e[2] for e in entries[1:]] + [len(raw)]
    return {(kind, n): raw[start:end] for (kind, n, start), end in zip(entries, ends)}


class Resident:
    def __init__(self, path):
        self.resources = resources(path)
        self.browser = (b'TlsC', 31) in self.resources
        self.tls11 = (b'TlsC', 21) in self.resources
        self.tls12 = (b'TlsC', 1) in self.resources or self.browser
        self.missing = False
        code = self.resources[b'libr', 0]
        cpu = self.cpu = uc.Uc(uc.UC_ARCH_M68K, uc.UC_MODE_BIG_ENDIAN)
        cpu.ctl_set_cpu_model(UC_CPU_M68K_M68000)
        cpu.mem_map(CODE, 0x32000)
        cpu.mem_write(CODE, code)
        cpu.mem_write(ENGINE, b'\x4e\x75')  # mock engine RTS
        cpu.mem_write(HOST, b'example.org\0')
        cpu.hook_add(uc.UC_HOOK_INTR, self.trap)
        cpu.hook_add(uc.UC_HOOK_CODE, self.step)
        self.call(CODE, TABLE)
        self.jump, initial = self.get(TABLE, 'II')
        assert CODE <= self.jump < CODE + len(code) and initial == 0
        cpu.mem_write(TABLE + 4, pack('I', STATE))

    def get(self, addr, fmt):
        fmt = '>' + fmt
        return struct.unpack(fmt, self.cpu.mem_read(addr, struct.calcsize(fmt)))

    def call(self, addr, *args):
        self.low = STACK
        self.calls = Counter()
        self.seen = []
        self.db_open = False
        self.cpu.mem_write(STACK - 8192, b'\xa5' * 8192)
        self.cpu.mem_write(STACK, pack('IH' + 'I' * len(args), STOP, REF, *args))
        self.cpu.reg_write(SP, STACK)
        self.cpu.emu_start(addr, STOP, count=100000)
        assert self.cpu.reg_read(PC) == STOP and self.cpu.reg_read(SP) == STACK + 4
        assert not self.db_open
        return self.cpu.reg_read(D0) & 0xffff

    def trap(self, cpu, number, _):
        pc, sp = cpu.reg_read(PC), cpu.reg_read(SP)
        trap, selector = self.get(pc, 'HH')
        assert (number, trap) == (47, 0x4e4f), (number, hex(pc), hex(trap))
        self.calls[selector] += 1
        ret = 0
        if selector == SYS_LIB:
            assert self.get(sp, 'H') == (REF,)
            cpu.reg_write(A0, TABLE)
        elif selector == STR_LEN:
            assert self.get(sp, 'I') == (HOST,)
            ret = 11
        elif selector == MEM_SET:
            dest, size, value = self.get(sp, 'IIB')
            assert 0 <= size < 8192 and value == 0
            cpu.mem_write(dest, bytes(size))
        elif selector == MEM_MOVE:
            dest, src, size = self.get(sp, 'III')
            assert 0 <= size < 8192
            cpu.mem_write(dest, bytes(cpu.mem_read(src, size)))
        elif selector == FIND_DB:
            card, name = self.get(sp, 'HI')
            assert card == 0 and cpu.mem_read(name, 9) == b'Palm TLS\0'
            ret = 0 if self.missing else DB_ID
        elif selector == OPEN_DB:
            assert self.get(sp, 'HIH') == (0, DB_ID, 1) and not self.db_open
            self.db_open = True
            cpu.reg_write(A0, DB_REF)
        elif selector == FIND_RES:
            db, kind, index, handle = self.get(sp, 'I4sHI')
            assert self.db_open and db == DB_REF and handle == 0
            key = kind, index
            ret = list(self.resources).index(key) if key in self.resources else 0xffff
        elif selector == CLOSE_DB:
            assert self.db_open and self.get(sp, 'I') == (DB_REF,)
            self.db_open = False
        else:
            raise AssertionError((hex(pc), hex(selector)))
        cpu.reg_write(D0, ret)
        cpu.reg_write(PC, pc + 4)

    def step(self, cpu, addr, size, _):
        sp = cpu.reg_read(SP)
        self.low = min(self.low, sp)
        if addr != ENGINE:
            assert CODE <= addr < CODE + len(self.resources[b'libr', 0]), hex(addr)
            self.calls['guest'] += 1
            return
        params, result = self.get(sp + 4, 'II')
        frame = bytes(cpu.mem_read(params, 82))
        self.seen.append(frame)
        assert self.get(result, 'H') == (1,)
        assert cpu.mem_read(result + 2, 176) == bytes(176)
        # A deterministic engine reply tests the wrappers' public field copies.
        reply = bytearray(178)
        put(reply, 0, 'HhHH', 0, -90, 47, 34)
        put(reply, 10, 'III', 71, 44, 132)
        put(reply, 170, 'IH', 89, 1)
        cpu.mem_write(result, bytes(reply))
        if self.get(params, 'H') == (10,):
            assert self.get(params + 34, 'II') == (OUTPUT, 240)
            cpu.mem_write(OUTPUT + 2, pack('HI', 0, self.get(params + 58, 'I')[0]))
        cpu.reg_write(D0, 0)

    def run(self, op, slot, mode='normal'):
        protocol = {'host': 3, 'stylus': 3, 'tls12': 0, 'tls11': 2}.get(mode, 1)
        self.missing = mode == 'unloaded_missing'
        if self.missing:
            protocol = 0  # The same value as a zero-initialized engine.
        invalid = mode.startswith('bad_') or self.missing
        busy = mode in ('busy', 'switch')
        if mode == 'switch' and not self.tls12:
            busy, invalid = False, True
        index, command, size = ENTRY[op]
        offset = self.get(self.jump + 2 * index, 'H')[0]
        state = bytearray(4100)
        put(state, 0, 'H', 1)
        if not self.missing:
            put(state, 26, 'I', ENGINE)
        put(state, 54, 'HH', protocol, int(not self.missing))
        for i, base in enumerate(CONTROL):
            occupied = op != 'open' or (not self.missing and (mode in ('busy', 'switch') or i < slot))
            opening = occupied and op in ('handshake', 'cancel') and i == slot
            put(state, base + 912, 'I', SID[i] if occupied else 0)
            put(state, base + 928, 'HHH', int(not self.missing), int(occupied and not opening), int(opening))
            if op == 'profile':
                put(state, base + 550, 'H', 1)
                put(state, base + 4, 'I', SID[i])
            if mode == 'stylus':
                put(state, base + 1754, 'B', int(i == slot))
        sid = 77 if mode == 'stale' else SID[slot]
        frame = bytearray(82)
        put(frame, 0, 'HI', command, STATE + CONTROL[slot])
        put(frame, 12, 'H', protocol)
        put(frame, 58, 'I', sid)
        drbg = {'host': 3756, 'stylus': 3874}.get(mode, 3638)
        put(frame, 78, 'I', STATE + drbg)
        source = b''
        if op == 'open':
            requested = {'switch': 0, 'bad_protocol': 4}.get(mode, protocol)
            options = {'bad_options': 0x200, 'stylus': 35}.get(mode, 3)
            if mode in ('host', 'stylus'):
                put(state, drbg + 112, 'I', 1)  # DRBG is already initialized.
            source = pack('5H5I', 30, 7, 16, 9 if mode == 'bad_verify' else 2, requested,
                          HOST + 11 if mode == 'bad_hostname' else HOST, TRUST,
                          0 if mode == 'bad_trust' else 1040, 0 if mode == 'bad_timeout' else 500,
                          options)
            put(frame, 6, 'HHH', 7, 16, 2)
            put(frame, 14, 'III', HOST, TRUST, 1040)
            put(frame, 54, 'III', 500, 1, {'host': 19, 'stylus': 42}.get(mode, options))
            put(state, 2, 'H', 0)
        if op in ('read', 'write', 'handshake'):
            source = pack('H5I', 22, sid, DATA, 316, 500, 1)
            put(frame, 54, 'III', 500, sid, 2 if op == 'handshake' else 1)
        if op in ('read', 'write'):
            put(frame, 26 if op == 'write' else 34, 'II', DATA, 316)
        elif op == 'profile':
            put(frame, 34, 'II', OUTPUT, size)
        self.cpu.mem_write(STATE, bytes(state))
        self.cpu.mem_write(INPUT, source + b'guard')
        self.cpu.mem_write(OUTPUT - 2, b'AB' + pack('H', size) + b'\xdd' * (size - 2) + b'CD')
        rc = self.call(self.jump + offset, INPUT if source else sid, OUTPUT)
        assert rc == (0x502 if invalid else 0), (op, mode, slot, rc)
        assert self.cpu.mem_read(INPUT, len(source) + 5) == source + b'guard'
        if op == 'open' and not invalid:
            put(state, 2, 'H', 1)
        assert self.cpu.mem_read(STATE, len(state)) == state
        expected = bytearray(size)
        put(expected, 0, 'H', size)
        if mode == 'stale' or busy or invalid:
            assert not self.seen
            put(expected, 2, 'H', 12 if busy else 1)
        else:
            assert self.seen == [frame], (op, slot, mode, self.seen, frame)
            if op == 'profile':
                put(expected, 4, 'I', sid)
            else:
                put(expected, 2, 'HhHH', 0, -90, 47, 34)
                if size == 24:
                    put(expected, 10, 'HIII', 1, 89, 0, 132)
                if op in ('read', 'write'):
                    put(expected, 10, 'I', 71)
        actual = self.cpu.mem_read(OUTPUT - 2, size + 4)
        assert actual == b'AB' + expected + b'CD', (op, slot, mode, actual, expected)
        return [self.calls['guest'], STACK - self.low, self.calls[MEM_SET], self.calls[MEM_MOVE],
                self.calls[FIND_RES], sum(self.calls[x] for x in (FIND_DB, OPEN_DB, FIND_RES, CLOSE_DB)),
                sum(v for k, v in self.calls.items() if k != 'guest')]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path, help='PalmTLS PRC or directory of all seven PRCs')
    parser.add_argument('candidate', type=Path, nargs='?', help='PalmTLS PRC or directory of all seven PRCs')
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(['package', 'build', 'operation', 'slot', 'case', 'guest', 'stack_bytes', 'memset',
                  'memmove', 'resource_lookups', 'db_traps', 'traps'])
    for name, source in vars(args).items():
        if source is None:
            continue
        paths = sorted(source.glob('PalmTLS*.prc')) if source.is_dir() else [source]
        assert len(paths) == (7 if source.is_dir() else 1)
        for path in paths:
            measure(path, name, out)


def measure(path, name, out):
    probe = Resident(path)
    for op in ENTRY:
        for slot in (0, 1):
            if op == 'open':
                modes = ['normal']
                if probe.tls11:
                    modes.append('tls11')
                if probe.tls12:
                    modes.append('tls12')
                if probe.browser:
                    modes.extend(['host', 'stylus'])
                if slot == 0:
                    modes.extend(['switch', 'busy', 'unloaded_missing', 'bad_options',
                                  'bad_protocol', 'bad_verify', 'bad_trust', 'bad_hostname',
                                  'bad_timeout'])
            else:
                modes = ['normal', 'stale', 'host', 'stylus']
            for mode in modes:
                out.writerow([path.name, name, op, slot, mode, *probe.run(op, slot, mode)])


if __name__ == '__main__':
    main()
