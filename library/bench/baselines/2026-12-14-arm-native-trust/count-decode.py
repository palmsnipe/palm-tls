#!/usr/bin/env python3
"""Compare linked certificate imports and cached anchor date checks on both PXA models."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import runpy
import struct
import sys
from unittest.mock import patch

previous = Path(__file__).resolve().parents[1] / '2026-12-14-arm-dn/count-decode.py'
dn = runpy.run_path(str(previous))
probe, tlv, contents = dn['probe'], dn['tlv'], dn['contents']
from crypto_oracle_test import ERROR, LEFT, OUTPUT, SUCCESS

ITEMS, IMPORT, CACHE = 25, 28, 29
DATE_FLAG = OUTPUT + 32 * 12
NODE = struct.Struct('>I36s36sHH')
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
SECOND = timedelta(seconds=1)


class DateDecode(dn['NameDecode']):
    def __init__(self, build, nm, model, native_dates):
        super().__init__(build, nm, model, native_names=True)
        self.native_dates = native_dates
        self.clock(NOW)

    def clock(self, now):
        # A synchronous import has already converted this instant to Palm's
        # nine 16-bit struct tm fields. Keep the epoch and cached date in sync.
        epoch = int(now.timestamp())
        self.tm = struct.pack('>9h', now.second, now.minute, now.hour, now.day,
                              now.month - 1, now.year - 1900, (now.weekday() + 1) % 7, 0, 0)
        self.cpu.mem_write(self.CLOCK, struct.pack('>QQ', epoch, epoch) + self.tm)

    def call_armlet(self, req):
        cmd = req[3]
        if cmd not in (IMPORT, CACHE):
            return super().call_armlet(req)
        assert self.native_dates and req[:LEFT] == bytes([1, 0, 0, cmd])
        if cmd == CACHE:
            self.calls[CACHE] += 1
            assert self.calls[CACHE] == 1
            assert struct.unpack_from('>I', req, LEFT)[0] == self.start
            assert req[LEFT + 4:LEFT + 22] == self.tm
            if self.fail_native:
                return ERROR
            before = bytes(req)
            self.cache_status = self.arm.invoke(req)
            assert self.cache_status in (SUCCESS, ERROR) and req == before
            return self.cache_status

        # Count either outer-template command as one call in the original
        # probe. Also record dated calls and positive results separately.
        self.calls[ITEMS] += 1
        self.dated += 1
        assert self.calls[ITEMS] == 1
        assert struct.unpack_from('>4I', req, LEFT) == (
            self.start, self.end - self.start, 0, self.template)
        assert req[LEFT + 16:LEFT + 34] == self.tm
        if self.fail_native or self.fail_import:
            req[OUTPUT:DATE_FLAG] = b'\xa5' * (DATE_FLAG - OUTPUT)
            struct.pack_into('>I', req, DATE_FLAG, 1)  # stale success must be ignored
            return ERROR
        before = bytes(req)
        status = self.arm.invoke(req)
        assert status in (SUCCESS, ERROR)
        assert req[:OUTPUT] == before[:OUTPUT] and req[DATE_FLAG + 4:] == before[DATE_FLAG + 4:]
        self.decoded = status == SUCCESS
        if self.decoded:
            self.valid, = struct.unpack_from('>I', req, DATE_FLAG)
            assert self.valid in (0, 1)
        return status

    def run(self, der, skew=0, enabled=True, fail_native=False, fail_size=None,
            fail_extensions=False, fail_name=0, fail_import=False):
        self.dated = self.valid = 0
        self.fail_import = fail_import
        outcome, stats = super().run(der, skew, enabled, fail_native, fail_size,
                                     fail_extensions, fail_name)
        stats.update(date_calls=self.dated, dates_verified=self.valid)
        if self.native_dates and self.measuring and enabled:
            assert self.dated == self.valid == 1
        return outcome, stats

    def cache(self, windows, fail=False, enabled=True):
        # Follow a non-contiguous traversal through actual 68K-layout nodes.
        # Halfword alignment is sufficient for a Palm allocation.
        self.start = self.INPUT + 2
        self.end = self.start + NODE.size * len(windows)
        order = list(range(0, len(windows), 2)) + list(range(1, len(windows), 2))
        data = bytearray(self.end - self.start)
        for index, (before, after) in enumerate(windows):
            assert len(before) <= 36 and len(after) <= 36
            link = self.start + NODE.size * order[index + 1] if index + 1 < len(order) else 0
            NODE.pack_into(data, NODE.size * order[index], link, before, after, len(before), len(after))
        self.cpu.mem_write(self.start, bytes(data))
        self.arm.machine.mem_write(self.start, bytes(data))
        self.cpu.mem_write(self.symbols['gArmletEnabled'], bytes([enabled]))
        self.pc.clear()
        self.calls.clear()
        self.native = 0
        self.cache_status = None
        self.fail_native = fail
        self.region = self.start, self.end
        try:
            result, _ = self.invoke('PalmTlsWolfCheckAnchorDates', (self.start,), False)
        finally:
            self.region = None
        assert self.cpu.mem_read(self.start, len(data)) == data
        assert self.arm.machine.mem_read(self.start, len(data)) == data
        assert self.calls[CACHE] == int(enabled and self.native_dates)
        assert result in (0, 1)
        return result, (sum(self.pc.values()), self.native)

    def check_clock_scope(self, der):
        """No trust clock, or no usable instant, must leave both checks to wolfSSL."""
        self.start, self.end = self.INPUT, self.INPUT + len(der)
        self.cpu.mem_write(self.start, der)
        self.arm.machine.mem_write(self.start, der)
        self.cpu.mem_write(self.symbols['gArmletEnabled'], b'\1')
        self.fail_native = self.fail_import = False
        for clock in (0, self.CLOCK):
            self.cpu.mem_write(self.symbols['TrustClockP'], struct.pack('>I', clock))
            self.cpu.mem_write(self.CLOCK, bytes(16))
            self.cpu.mem_write(self.CERT, bytes(2))
            self.cpu.mem_write(self.REQUEST + DATE_FLAG, struct.pack('>I', 1))
            self.decoded = False
            self.calls.clear()
            self.invoke('PalmTlsArmletCertItems',
                        (self.start, len(der), 0, self.template, self.CERT), False)
            assert self.decoded and self.calls == {ITEMS: 1}
            assert self.cpu.mem_read(self.CERT, 2) == bytes(2)
            result, _ = self.invoke('PalmTlsArmletAnchorDates', (self.start,), False)
            assert result == 0 and self.calls == {ITEMS: 1}


def utc(value):
    return tlv(0x17, value)


def generalized(value):
    return tlv(0x18, value)


WINDOW = utc(b'200101000000Z'), utc(b'400101000000Z')


def date_cases():
    start = NOW.replace(year=2020)
    end = NOW.replace(year=2040)
    for boundary in (start, end):
        for delta in (-1, 0, 1):
            now = boundary + delta * SECOND
            yield now, WINDOW, start <= now <= end
    yield NOW, (utc(b'260101000000Z'), utc(b'260101000000Z')), True
    yield NOW, (utc(b'500101000000Z'), utc(b'491231235959Z')), True
    yield NOW, (utc(b'491231235959Z'), generalized(b'20510101000000Z')), False
    yield NOW, (generalized(b'19490101000000Z'), utc(b'500101000000Z')), False
    leap = datetime(2024, 2, 29, 23, 59, 59, tzinfo=timezone.utc)
    stamp = generalized(b'20240229235959Z')
    for delta in (-1, 0, 1):
        yield leap + delta * SECOND, (stamp, stamp), delta == 0
    yield leap, (utc(b'240229235959Z'), generalized(b'20501231235959Z')), True
    for malformed in (utc(b'20A101000000Z'), utc(b'200101000000X'), utc(b'2001010000Z'),
                      generalized(b'2024010100000XZ'), generalized(b'20240101000000')):
        yield NOW, (malformed, WINDOW[1]), False
        yield NOW, (WINDOW[0], malformed), False


def change_dates(der, window):
    (tag, cert), = contents(der)
    (seq, tbs), *signature = contents(cert)
    fields = list(contents(tbs))
    index = 3 + int(fields[0][0] == 0xa0)
    assert tag == seq == fields[index][0] == 0x30
    fields[index] = 0x30, b''.join(window)
    return tlv(tag, tlv(seq, b''.join(tlv(*part) for part in fields)) +
               b''.join(tlv(*part) for part in signature))


def date_controls(args):
    for model in ('pxa255', 'pxa270'):
        old = DateDecode(args.baseline, args.nm, model, False)
        new = DateDecode(args.candidate, args.nm, model, True)
        for length in (8, 32):
            windows = [WINDOW] * length
            expected, a = old.cache(windows)
            got, b = new.cache(windows)
            assert expected == got == 1 and new.cache_status == SUCCESS
            print(model, length, 'cached anchors', a[0], '->', b[0], 'guest instructions',
                  a[1], '->', b[1], 'ARM instructions', file=sys.stderr)
        old.disable_counts()
        new.disable_counts()
        root = probe['read_roots'](args.trust[0])[0]
        totals = Counter()
        for index, (now, window, valid) in enumerate(date_cases()):
            old.clock(now)
            new.clock(now)
            sample = change_dates(root, window)
            reference, _ = old.run(sample, index % 4)
            assert (reference[0] == 0) == valid, (now, window, reference[0])
            for fail in (False, True):
                got, stats = new.run(sample, index % 4, fail_import=fail)
                assert got[0] == reference[0], (now, window, got[0], reference[0])
                if valid:
                    assert got == reference, (now, window)
                assert stats['date_calls'] == 1 and stats['dates_verified'] == int(valid and not fail)
                totals['imports'] += 1
            reference, _ = old.cache([window])
            assert reference == valid, (now, window, reference)
            for options in ({}, {'fail': True}, {'enabled': False}):
                got, _ = new.cache([window], **options)
                assert got == reference, (now, window, options)
                if not options:
                    assert new.cache_status == (SUCCESS if valid else ERROR)
                totals['cache'] += 1
        old.clock(NOW)
        new.clock(NOW)
        # A noncanonical length or out-of-range field can still be accepted
        # by the linked parser. A native miss must defer that decision.
        for before in (utc(b'200101000000Z!'), utc(b'200101000060Z')):
            window = before, WINDOW[1]
            sample = change_dates(root, window)
            expected, _ = old.run(sample)
            got, stats = new.run(sample)
            assert not stats['dates_verified'] and got == expected
            reference, _ = old.cache([window])
            assert new.cache([window])[0] == reference and new.cache_status == ERROR
            totals['imports'] += 1
            totals['cache'] += 1
        for index in (0, 16, 31):
            windows = [WINDOW] * 32
            windows[index] = WINDOW[0], utc(b'251231235959Z')
            reference, _ = old.cache(windows)
            got, _ = new.cache(windows)
            assert reference == got == 0 and new.cache_status == ERROR
            assert new.cache(windows, fail=True)[0] == 0
            totals['cache'] += 2
        new.check_clock_scope(root)
        print(model, 'matched', totals['imports'], 'import and', totals['cache'],
              'cached date controls', file=sys.stderr)


def main():
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('trust', type=Path, nargs='+', help='Benchmark PEM bundles from 2020 to 2040')
    for option in ('leaf', 'intermediate'):
        parser.add_argument('--' + option, type=Path, action='append', default=[], help='DER certificate')
    args = parser.parse_args()
    probe['compare'](args, lambda path, nm, model:
                     DateDecode(path, nm, model, path == args.candidate))
    # Reuse the existing Name, extension and leaf checks with the new pair
    # of linked decoders. The previous study remains independently runnable.
    with patch.dict(dn['controls'].__globals__, NameDecode=DateDecode):
        dn['controls'](args)
        if args.leaf or args.intermediate:
            dn['other_certificates'](args)
    date_controls(args)


if __name__ == '__main__':
    main()
