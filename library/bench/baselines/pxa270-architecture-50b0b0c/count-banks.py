#!/usr/bin/env python3
"""Run both native relocation protocols through packaged SessionOpen."""
import argparse
import csv
import importlib
import itertools
from pathlib import Path
import sys

# Reuse the existing trap model, linked pointer reconstruction, all-bank
# image comparisons, and resource ownership checks unchanged.
root = next(path for path in Path(__file__).resolve().parents if (path / 'bench/baselines').is_dir())
sys.path.insert(0, str(root / 'bench/baselines/2026-12-11-arm-relocate'))
probe = importlib.import_module('count-loader')
ar = probe.ar


class BankLoader(probe.Loader):
    def __init__(self, *args):
        super().__init__(*args)
        # Bank requests also read destination pointers from the resident state.
        self.arm.mem_map(probe.api.STATE & ~4095, 8192)
        # The original probe records the byte position of the first
        # offset, after each two-word target header.
        spans = []
        for source, items in itertools.groupby(self.groups, key=lambda group: group[0]):
            groups = list(items)
            spans.append((source, groups[0][2] - 4, sum(2 + g[3] for g in groups)))
        self.groups = spans

    def native(self, sp):
        entry, ptr = self.get(sp, 'II')
        assert entry == self.arm_entry and self.arm_handle in self.locked
        assert self.mode not in ('unsupported', 'prior_failure', 'lock_failure')
        version, scratch, size, groups, words, targets = self.get(ptr, '6I')
        assert version == 0x01020017
        index = self.calls[0xa45a] - 1
        if index:
            source, pos, count = self.groups[index - 1]
            assert scratch == (probe.BANK[3] if source == 3 else probe.SCRATCH)
            assert (size, groups, words) == (len(self.banks[source]), self.table + pos, count)
            assert self.get(targets, '5I') == tuple(probe.BANK[:len(self.banks)] + [0] * (5 - len(self.banks)))
        else:
            assert (size, words) == (10, 6)
            assert self.get(targets, '5I') == (0x12340004, 0, 0, 0, 0x23450004)
            assert self.get(groups, '6H') == (0, 1, 0, 4, 1, 3)
        arm = self.arm
        inputs = [(ptr, 24), (targets, 20), (groups, 2 * words)]
        for addr, length in inputs + [(scratch, size)]:
            arm.mem_write(addr, bytes(self.cpu.mem_read(addr, length)))
        for reg, value in ((ar.UC_ARM_REG_R0, 0), (ar.UC_ARM_REG_R1, ptr),
                           (ar.UC_ARM_REG_R2, 0), (ar.UC_ARM_REG_SP, probe.ARM_TOP),
                           (ar.UC_ARM_REG_LR, probe.ARM_STOP)):
            arm.reg_write(reg, value)
        arm.emu_start(entry, probe.ARM_STOP, count=1000000)
        assert arm.reg_read(ar.UC_ARM_REG_PC) == probe.ARM_STOP
        assert arm.reg_read(ar.UC_ARM_REG_SP) == probe.ARM_TOP
        assert arm.reg_read(ar.UC_ARM_REG_R0) == 256
        for addr, length in inputs:
            assert arm.mem_read(addr, length) == self.cpu.mem_read(addr, length)
        result = arm.mem_read(scratch, size)
        if self.mode == 'bad_answer' and index == 0:
            result[0] ^= 1
        self.cpu.mem_write(scratch, bytes(result))
        if self.mode == 'group_failure' and index and source == 1:
            return 0xffffffff
        return 256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('checks require Python assertions')
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(['package', 'protocol', 'model', 'build', 'case', 'guest', 'arm', 'native_calls',
                  'traps', 'guest_stack', 'arm_stack', 'max_scratch', 'writes', 'status', 'banks_sha256'])
    paths = sorted(args.baseline.glob('PalmTLSArm*.prc'))
    assert len(paths) == 4
    for old in paths:
        new = args.candidate / old.name
        original, updated = map(probe.api.resources, (old, new))
        for key, blob in original.items():
            if key[0] in (b'TlsC', b'TlsR'):
                assert updated[key] == blob
        for protocol, (_, first, _, _) in probe.PROTOCOLS.items():
            if (b'TlsC', first) not in original:
                continue
            for model in probe.MODELS:
                result = probe.Loader(old, protocol, model, 'normal').cold(True)
                out.writerow([old.name, protocol, model, 'baseline', 'normal', *result])
                expected = result[-1]
                modes = ['normal']
                if old.name == 'PalmTLSArm.prc' and protocol == 'tls13':
                    modes += ['unsupported', 'prior_failure', 'lock_failure', 'bad_answer',
                              'database', 'group_failure']
                for mode in modes:
                    result = BankLoader(new, protocol, model, mode).cold(True)
                    assert result[-1] == ('' if mode == 'group_failure' else expected)
                    out.writerow([old.name, protocol, model, 'candidate', mode, *result])


if __name__ == '__main__':
    main()
