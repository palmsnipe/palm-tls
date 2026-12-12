#!/usr/bin/env python3
"""Exercise the packaged loader and ARM relocation from public SessionOpen.

Read the resident and protocol resources from each PRC. The engine is
mocked at its entry point after inspecting the entire relocated image.
OS traps are counted, with their internals simulated. The actual ARM
resource runs in a second Unicorn CPU. Use count-dispatch.py alongside.
"""
import argparse
import csv
import hashlib
import importlib
import struct
import sys
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as ar

api = importlib.import_module('count-dispatch')
pack, put = api.pack, api.put
A0, SP, D0, PC = api.A0, api.SP, api.D0, api.PC
WORK_ID, WORK_REF, DYNAMIC = 0x5988, 0x7822, 0x5610
SOURCE, SOURCE_HANDLES, DEST_HANDLES = 0x1000000, 0x510000, 0x520000
BANK = [0x2000000 + i * 0x20000 + (2 if i & 1 else 0) for i in range(5)]
SCRATCH, ARM_TOP, ARM_STOP = 0x2200002, 0x2420000, 0x2440000
PROTOCOLS = {'tls11': (2, 21, 3, 4), 'tls12': (0, 1, 1, 4),
             'tls13': (1, 11, 2, 5), 'browser': (3, 31, 4, 5)}
MODELS = {'pxa255': ar.UC_CPU_ARM_PXA255, 'pxa270': ar.UC_CPU_ARM_PXA270,
          'ti925t': ar.UC_CPU_ARM_TI925T}


def expected(resources, protocol):
    """Derive absolute addresses independently from the original linked pointers."""
    _, first, table, count = PROTOCOLS[protocol]
    banks = [bytearray(resources[b'TlsC', first + i]) for i in range(count)]
    data = resources[b'TlsR', table]
    words = struct.unpack('>' + str(len(data) // 2) + 'H', data)
    assert words[:2] == (2, len(words) - 2)
    groups = []
    pos = 2
    while pos < len(words):
        source, size = words[pos:pos + 2]
        pos += 2
        end = pos + size
        bank = banks[source]
        while pos < end:
            target, n = words[pos:pos + 2]
            pos += 2
            groups.append((source, target, pos * 2, n))
            for off in words[pos:pos + n]:
                linked = struct.unpack_from('>I', bank, off * 2)[0]
                assert linked >> 16 == (0x11 + target) << 8
                put(bank, off * 2, 'I', BANK[target] + (linked & 0xffff))
            pos += n
        assert pos == end
    return banks, groups


class Loader(api.Resident):
    def __init__(self, path, protocol, model, mode):
        self.mode, self.model, self.protocol = mode, model, protocol
        super().__init__(path)
        self.banks, self.groups = expected(self.resources, protocol)
        self.handles, self.sizes, self.features = {}, {}, set()
        self.locked, self.held = set(), set()
        self.temp, self.work, self.work_open = False, False, False
        self.max_scratch = 0
        self.loaded = []
        self.written = []
        self.arm = None
        self.arm_entry = self.arm_handle = 0
        self.cpu.mem_map(SOURCE, 0x200000)
        self.cpu.mem_map(BANK[0], 0x230000)
        for i, (key, data) in enumerate(self.resources.items()):
            addr = SOURCE + 0x10000 * i
            handle = SOURCE_HANDLES + 4 * i
            self.handles[handle] = addr
            self.sizes[handle] = len(data)
            self.cpu.mem_write(addr, data)
            if key == (b'TlsR', PROTOCOLS[protocol][2]):
                self.table = addr
            if key == (b'armc', 1):
                self.arm_entry = addr
                self.arm_handle = handle
                arm = self.arm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM | uc.UC_MODE_LITTLE_ENDIAN)
                arm.ctl_set_cpu_model(MODELS[model])
                for start, length in [(SOURCE, 0x200000), (BANK[0], 0x230000),
                                      (api.STACK - 8192, 8192), (ARM_TOP - 65536, 65536),
                                      (ARM_STOP, 4096)]:
                    arm.mem_map(start, length)
                arm.mem_write(addr, data)
                arm.hook_add(uc.UC_HOOK_CODE, self.native_step)
        self.native_low = ARM_TOP

    def native_step(self, cpu, addr, size, _):
        self.calls['arm'] += 1
        self.native_low = min(self.native_low, cpu.reg_read(ar.UC_ARM_REG_SP))

    def native(self, sp):
        entry, ptr = self.get(sp, 'II')
        assert entry == self.arm_entry and self.arm_handle in self.locked
        assert self.mode not in ('unsupported', 'prior_failure', 'lock_failure')
        request = bytes(self.cpu.mem_read(ptr, 24))
        version, scratch, size, offsets, count, base = struct.unpack('>6I', request)
        assert version == 0x01000017  # ABI version 1, reserved fields 0, command 23
        index = self.calls[0xa45a] - 1
        if index:
            source, target, pos, n = self.groups[index - 1]
            assert scratch == (BANK[3] if source == 3 else SCRATCH)
            assert (size, offsets, count, base) == (len(self.banks[source]), self.table + pos, n, BANK[target])
        else:
            assert (size, count, base) == (10, 2, 0x12340004)
        arm = self.arm
        for addr, length in ((ptr, 24), (scratch, size), (offsets, count * 2)):
            arm.mem_write(addr, bytes(self.cpu.mem_read(addr, length)))
        for reg, value in ((ar.UC_ARM_REG_R0, 0), (ar.UC_ARM_REG_R1, ptr),
                           (ar.UC_ARM_REG_R2, 0), (ar.UC_ARM_REG_SP, ARM_TOP),
                           (ar.UC_ARM_REG_LR, ARM_STOP)):
            arm.reg_write(reg, value)
        arm.emu_start(entry, ARM_STOP, count=1000000)
        assert arm.reg_read(ar.UC_ARM_REG_PC) == ARM_STOP
        assert arm.reg_read(ar.UC_ARM_REG_SP) == ARM_TOP
        assert arm.mem_read(ptr, 24) == request
        assert arm.mem_read(offsets, count * 2) == self.cpu.mem_read(offsets, count * 2)
        result = arm.mem_read(scratch, size)
        status = arm.reg_read(ar.UC_ARM_REG_R0)
        assert status == 256
        if self.mode == 'bad_answer' and index == 0:
            result[0] ^= 1
        self.cpu.mem_write(scratch, bytes(result))
        # Return an error after the first actual mutations of the second bank.
        if self.mode == 'group_failure' and index and source == 1:
            return 0xffffffff
        return status

    def step(self, cpu, addr, size, data):
        if addr != BANK[0]:
            return super().step(cpu, addr, size, data)
        sp = cpu.reg_read(SP)
        self.low = min(self.low, sp)
        ret, params, result = self.get(sp, 'III')
        cmd, control = self.get(params, 'HI')
        self.loaded.append(cmd)
        assert control == api.STATE + api.CONTROL[0]
        assert self.arm_handle not in self.held
        for i, expected_bank in enumerate(self.banks):
            assert cpu.mem_read(BANK[i], len(expected_bank)) == expected_bank, (i, self.mode)
        assert self.get(api.STATE + 54, 'HH') == (PROTOCOLS[self.protocol][0], 1)
        if cmd == 1:
            cpu.mem_write(control + 928, pack('H', 1))
        else:
            assert cmd == 2
            cpu.mem_write(result + 170, pack('I', 1))
        cpu.mem_write(result, bytes(2))
        cpu.reg_write(D0, 0)
        cpu.reg_write(SP, sp + 4)
        cpu.reg_write(PC, ret)

    def trap(self, cpu, number, data):
        pc, sp = cpu.reg_read(PC), cpu.reg_read(SP)
        trap, sel = self.get(pc, 'HH')
        assert (number, trap) == (47, 0x4e4f), (number, hex(pc))
        if sel in (api.SYS_LIB, api.STR_LEN, api.MEM_SET, api.OPEN_DB, api.FIND_RES):
            return super().trap(cpu, number, data)
        self.calls[sel] += 1
        arg, = self.get(sp, 'I')
        ret, ptr = 0, None
        if sel == api.FIND_DB:
            card, addr = self.get(sp, 'HI')
            assert card == 0
            name = bytes(cpu.mem_read(addr, 16)).split(b'\0')[0]
            if name == b'Palm TLS':
                ret = api.DB_ID
            else:
                assert name == b'Palm TLS Work'
                ret = WORK_ID if self.work else 0
        elif sel == 0xa041:  # DmCreateDatabase
            assert not self.work and not self.features
            self.work = True
        elif sel == 0xa3b0:  # DmOpenDBNoOverlay
            card, ident, flags = self.get(sp, 'HIH')
            if ident == WORK_ID:
                assert self.work and flags == 7
                self.work_open, ptr = True, WORK_REF
            else:
                assert ident == api.DB_ID and flags == 5 and not self.db_open
                self.db_open, ptr = True, api.DB_REF
        elif sel == api.CLOSE_DB:
            if arg == WORK_REF:
                assert self.work_open
                self.work_open = False
            else:
                assert self.db_open and arg == api.DB_REF
                self.db_open = False
        elif sel == 0xa042:  # DmDeleteDatabase
            assert self.work and not self.work_open
            self.work = False
        elif sel == 0xa06e:  # DmGetResourceIndex
            db, index = self.get(sp, 'IH')
            assert db == api.DB_REF and self.db_open
            ptr = SOURCE_HANDLES + 4 * index
            assert ptr in self.handles and ptr not in self.held
            self.held.add(ptr)
        elif sel == 0xa02d:  # MemHandleSize
            ret = self.sizes[arg]
        elif sel == 0xa021:  # MemHandleLock
            assert arg in self.held and arg not in self.locked
            if arg == self.arm_handle and self.mode == 'lock_failure':
                ptr = 0
            else:
                self.locked.add(arg)
                ptr = self.handles[arg]
        elif sel == 0xa022:  # MemHandleUnlock
            self.locked.remove(arg)
        elif sel in (0xa061, 0xa02b):  # DmReleaseResource, MemHandleFree
            assert arg not in self.locked and (arg == DYNAMIC) == (sel == 0xa02b)
            self.held.remove(arg)
        elif sel == 0xa27b:  # FtrGet
            creator, index, addr = self.get(sp, '4sHI')
            if creator == b'psys':
                assert index == 2
                model = 0x140000 if self.model == 'ti925t' else 0x160000
                cpu.mem_write(addr, pack('I', 0x170000 if self.mode == 'unsupported' else model))
            else:
                assert creator == b'PTLS'
                ret = 1
        elif sel == 0xa35a:  # FtrPtrNew
            creator, feature, size, addr = self.get(sp, '4sHII')
            i = feature - 0x4300
            assert creator == b'PTLS' and i != 3 and size == len(self.banks[i])
            if self.mode == 'database' and i == 2:
                ret = 1
            else:
                self.features.add(i)
                cpu.mem_write(addr, pack('I', BANK[i]))
        elif sel == 0xa35b:  # FtrPtrFree
            self.features.remove(self.get(sp + 4, 'H')[0] - 0x4300)
        elif sel == 0xa018:  # MemPtrHeapID
            assert arg in BANK
            ret = 1
        elif sel == 0xa03e:  # MemHeapDynamic
            assert self.get(sp, 'H') == (1,)
        elif sel in (0xa06c, 0xa01e):  # DmNewResource, MemHandleNew
            if sel == 0xa06c:
                db, kind, i, size = self.get(sp, 'I4sHI')
                assert self.work_open and db == WORK_REF and kind == b'TlsW' and i != 3
                ptr = DEST_HANDLES + 4 * i
            else:
                i, size, ptr = 3, arg, DYNAMIC
            assert size == len(self.banks[i])
            self.held.add(ptr)
            self.handles[ptr] = BANK[i]
        elif sel == 0xa032:  # MemHandleSetOwner
            assert arg == DYNAMIC
        elif sel == 0xa013:  # MemPtrNew
            assert not self.temp and 0 < arg <= 65536
            self.max_scratch = max(self.max_scratch, arg)
            self.temp, ptr = True, SCRATCH
        elif sel == 0xa012:  # MemPtrFree
            assert arg == SCRATCH and self.temp
            self.temp = False
        elif sel == api.MEM_MOVE:
            dest, src, size = self.get(sp, 'III')
            assert size <= 65536
            cpu.mem_write(dest, bytes(cpu.mem_read(src, size)))
        elif sel == 0xa076:  # DmWrite
            dest, offset, src, size = self.get(sp, 'IIII')
            i = BANK.index(dest)
            assert i != 3 and offset == 0 and src == SCRATCH
            assert cpu.mem_read(src, size) == self.banks[i]
            cpu.mem_write(dest, bytes(self.banks[i]))
            self.written.append(i)
        elif sel == 0xa0f7:  # TimGetTicks
            ret = 5000
        elif sel == 0xa45a:  # PceNativeCall
            ret = self.native(sp)
        else:
            raise AssertionError((hex(sel), hex(pc)))
        if ptr is not None:
            cpu.reg_write(A0, ptr)
        cpu.reg_write(D0, ret)
        cpu.reg_write(PC, pc + 4)

    def cold(self, candidate):
        protocol = PROTOCOLS[self.protocol][0]
        state = bytearray(4100)
        put(state, 0, 'H', 1)
        if self.mode == 'prior_failure':
            put(state, 4, 'H', 2)
        if protocol == 3:
            put(state, 3756 + 112, 'I', 1)
        self.cpu.mem_write(api.STATE, bytes(state))
        source = pack('5H5I', 30, 7, 16, 2, protocol, api.HOST, api.TRUST, 1040, 500, 3)
        self.cpu.mem_write(api.INPUT, source)
        self.cpu.mem_write(api.OUTPUT, pack('H', 24) + bytes(22))
        offset = self.get(self.jump + 2 * api.ENTRY['open'][0], 'H')[0]
        assert self.call(self.jump + offset, api.INPUT, api.OUTPUT) == 0
        status = self.get(api.OUTPUT + 2, 'H')[0]
        assert not self.temp and not self.db_open
        assert not any(SOURCE_HANDLES <= handle < DEST_HANDLES for handle in self.held)
        if self.mode == 'group_failure':
            assert not self.loaded and status == 4 and self.written == [0]
            assert not self.held and not self.locked and not self.features
            assert not self.work and not self.work_open
            assert self.cpu.mem_read(api.STATE + 6, 3632) == bytes(3632)
            digest = ''
        else:
            assert status == 0 and self.loaded == [1, 2], (self.mode, status, self.loaded)
            storage = [i for i in range(len(self.banks)) if i != 3]
            assert self.written == storage
            assert self.work == self.work_open == (not self.arm or self.mode == 'database')
            assert self.features == (set() if self.work else set(storage))
            handles = {DYNAMIC} | ({DEST_HANDLES + 4 * i for i in storage} if self.work else set())
            assert self.held == self.locked == handles
            digest = hashlib.sha256(b''.join(self.banks)).hexdigest()
            expected_calls = 0
            if candidate and self.arm:
                if self.mode == 'bad_answer':
                    expected_calls = 1
                elif self.mode in ('normal', 'database'):
                    expected_calls = 1 + len(self.groups)
            assert self.calls[0xa45a] == expected_calls, (self.mode, self.calls, expected_calls)
        return [self.calls['guest'], self.calls['arm'], self.calls[0xa45a],
                sum(v for k, v in self.calls.items() if isinstance(k, int)),
                api.STACK - self.low, ARM_TOP - self.native_low, self.max_scratch,
                len(self.written), status, digest]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path, help='Directory of PRCs from 757f739')
    parser.add_argument('candidate', type=Path, help='Directory of candidate PRCs')
    parser.add_argument('--full-only', action='store_true')
    parser.add_argument('--model', choices=MODELS, action='append',
                        help='ARM model, repeat for multiple models. Defaults to PXA255 and PXA270.')
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(['package', 'protocol', 'model', 'build', 'case', 'guest', 'arm', 'native_calls',
                  'traps', 'guest_stack', 'arm_stack', 'max_scratch', 'writes', 'status', 'banks_sha256'])
    pattern = 'PalmTLSArm.prc' if args.full_only else 'PalmTLS*.prc'
    paths = sorted(args.baseline.glob(pattern))
    assert len(paths) == (1 if args.full_only else 7)
    for old in paths:
        new = args.candidate / old.name
        original = api.resources(old)
        updated = api.resources(new)
        for key, blob in original.items():
            if key[0] in (b'TlsC', b'TlsR'):
                assert updated[key] == blob
        for protocol, (_, first, _, _) in PROTOCOLS.items():
            if (b'TlsC', first) not in original:
                continue
            models = (args.model or ['pxa255', 'pxa270']) if (b'armc', 1) in original else ['m68000']
            for model in models:
                expected_hash = None
                for name, case, path in [('baseline', 'normal', old), ('candidate', 'normal', new)]:
                    result = Loader(path, protocol, model, case).cold(name == 'candidate')
                    out.writerow([old.name, protocol, model, name, case, *result])
                    if name == 'baseline':
                        expected_hash = result[-1]
                    else:
                        assert result[-1] == expected_hash
                if old.name == 'PalmTLSArm.prc' and protocol == 'tls13':
                    for mode in ('unsupported', 'prior_failure', 'lock_failure', 'bad_answer',
                                 'database', 'group_failure'):
                        result = Loader(new, protocol, model, mode).cold(True)
                        assert result[-1] == ('' if mode == 'group_failure' else expected_hash)
                        out.writerow([old.name, protocol, model, 'candidate', mode, *result])


if __name__ == '__main__':
    main()
