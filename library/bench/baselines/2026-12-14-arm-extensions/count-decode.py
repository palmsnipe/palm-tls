#!/usr/bin/env python3
"""Compare linked ParseCert, including the native X.509 extensions scanner."""
import argparse
from collections import Counter
from pathlib import Path
import runpy
import struct
import sys

previous = Path(__file__).resolve().parents[1] / '2026-12-14-arm-trust/count-decode.py'
trust = runpy.run_path(str(previous))
probe = trust['probe']
from crypto_oracle_test import ERROR, LEFT, OUTPUT, SUCCESS, der_header

EXTENSIONS = 26
MAX_COUNT = 12
SCRATCH_END = OUTPUT + 4 + MAX_COUNT * 8


def tlv(tag, body):
    return der_header(tag, len(body)) + body


def contents(der):
    """Split only intact benchmark fixtures, before making test variants."""
    while der:
        tag, size = der[:2]
        header = 2
        if size >= 128:
            assert size in (129, 130)
            header += size - 128
            size = int.from_bytes(der[2:header], 'big')
        end = header + size
        assert end <= len(der)
        yield tag, der[header:end]
        der = der[end:]


def fixture(der):
    (tag, cert), = contents(der)
    (tbs_tag, tbs), *signature = contents(cert)
    assert tag == tbs_tag == 0x30
    fields = list(contents(tbs))
    entries = []
    if fields[-1][0] == 0xa3:
        (seq, encoded), = contents(fields.pop()[1])
        assert seq == 0x30
        entries = [tlv(*part) for part in contents(encoded)]

    def rebuild(container):
        body = b''.join(tlv(*part) for part in fields) + container
        return tlv(tag, tlv(tbs_tag, body) + b''.join(tlv(*part) for part in signature))

    return entries, rebuild


class ExtensionDecode(trust['TrustDecode']):
    def __init__(self, build, nm, model, candidate):
        super().__init__(build, nm, model, expect_x509=True)
        self.candidate = candidate
        self.region = None

    def check_read(self, cpu, kind, address, size, value, data):
        if self.region:
            first, end = self.region
            assert first <= address <= end - size, ('extension read', hex(address), size)
        else:
            super().check_read(cpu, kind, address, size, value, data)

    def call_armlet(self, req):
        if req[3] != EXTENSIONS:
            return super().call_armlet(req)
        self.calls[EXTENSIONS] += 1
        assert self.candidate and self.calls[EXTENSIONS] == 1
        assert req[:LEFT] == bytes([1, 0, 0, EXTENSIONS])
        addr, size = struct.unpack_from('>2I', req, LEFT)
        assert 1 <= size <= 32767 and self.start <= addr <= self.end - size
        self.container = bytes(self.cpu.mem_read(addr, size))
        if self.fail_native or self.fail_extensions:
            req[OUTPUT:SCRATCH_END] = b'\xa5' * (SCRATCH_END - OUTPUT)
            return ERROR
        before = bytes(req)
        self.region = (addr, addr + size)
        try:
            status = self.arm.invoke(req)
        finally:
            self.region = None
        assert status in (SUCCESS, ERROR), status
        assert req[:OUTPUT] == before[:OUTPUT] and req[SCRATCH_END:] == before[SCRATCH_END:]
        if status == SUCCESS:
            self.count, = struct.unpack_from('>I', req, OUTPUT)
            assert 1 <= self.count <= MAX_COUNT
            for i in range(self.count):
                oid, n, _, value, length = struct.unpack_from('>HBBHH', req, OUTPUT + 4 + i * 8)
                assert 0 < oid < oid + n <= value <= value + length <= size
        return status

    def run(self, der, skew=0, enabled=True, fail_native=False, fail_size=None,
            fail_extensions=False):
        self.fail_extensions = fail_extensions
        self.count, self.container = 0, None
        outcome, metrics = super().run(der, skew, enabled, fail_native, fail_size)
        metrics['extension_calls'] = self.calls[EXTENSIONS]
        metrics['extensions'] = self.count
        if self.candidate and enabled and not fail_native and not fail_size and der in self.roots:
            entries, _ = fixture(der)
            if entries:
                assert self.container == wrap(b''.join(entries))
                assert self.count == (0 if fail_extensions else len(entries))
        return outcome, metrics


def wrap(entries):
    return tlv(0xa3, tlv(0x30, entries))


def variants(entries):
    def unknown(index, flags=b''):
        oid = tlv(6, bytes.fromhex('2b0601040183b203') + bytes([index]))
        return tlv(0x30, oid + flags + tlv(4, b'\x05\x00'))

    body = b''.join(entries)
    yield 'absent', b'', None
    yield 'empty', wrap(b''), 0
    if entries:
        yield 'duplicate', wrap(body + entries[0]), len(entries) + 1
        # A deferred critical-extension error must not hide a later
        # duplicate or a malformed value in a recognized extension.
        critical = unknown(1, b'\x01\x01\xff')
        yield 'critical then duplicate', wrap(critical + body + entries[0]), len(entries) + 2
        bad_constraints = tlv(0x30, tlv(6, bytes.fromhex('551d13')) + tlv(4, b'\x30\x01'))
        yield 'critical then invalid constraints', wrap(critical + bad_constraints), 2
        # An SKI before other extensions can cause a nested SHA-256 call.
        yield 'reversed', wrap(b''.join(reversed(entries))), len(entries)
    yield 'unknown', wrap(body + unknown(1)), len(entries) + 1
    yield 'critical', wrap(unknown(1, b'\x01\x01\xff') + body), len(entries) + 1
    yield 'critical byte one', wrap(unknown(1, b'\x01\x01\x01') + body), len(entries) + 1
    yield 'explicit false', wrap(unknown(1, b'\x01\x01\x00') + body), len(entries) + 1
    yield 'bad critical length', wrap(unknown(1, b'\x01\x02\x00\xff')), 0
    for count in (1, MAX_COUNT, MAX_COUNT + 1):
        yield f'{count} entries', wrap(b''.join(unknown(i) for i in range(count))), (
            count if count <= MAX_COUNT else 0)
    sample = unknown(1)
    for offset in (1, 3, len(sample) - 3):
        for delta in (-1, 1):
            item = bytearray(sample)
            item[offset] += delta
            yield f'length {offset} {delta:+d}', wrap(body + item), 0
    yield 'indefinite', wrap(b'\x30\x80' + sample[2:] + b'\x00\x00'), 0
    yield 'trailing byte', wrap(sample + b'\x00'), 0


def extension_controls(args):
    before = ExtensionDecode(args.baseline, args.nm, 'pxa255', False)
    after = ExtensionDecode(args.candidate, args.nm, 'pxa255', True)
    before.disable_counts()
    after.disable_counts()
    totals = Counter()
    for path in args.trust:
        der = probe['read_roots'](path)[0]
        entries, rebuild = fixture(der)
        if entries:
            assert der == rebuild(wrap(b''.join(entries)))
            for skew in range(4):
                reference, _ = before.run(der, skew)
                got, stats = after.run(der, skew, fail_extensions=True)
                assert stats['x509_success'] and stats['extension_calls'] == 1
                assert not stats['extensions'] and got == reference
                totals['failed'] += 1
        for n, (case, container, count) in enumerate(variants(entries)):
            modified = rebuild(container)
            expected, _ = before.run(modified, n % 4)
            got, stats = after.run(modified, n % 4)
            assert got[0] == expected[0], (case, got[0], expected[0])
            if not got[0]:
                assert got == expected, case
            if count is not None:
                assert stats['extension_calls'] == 1 and stats['extensions'] == count, (case, stats)
            totals['rejected' if got[0] else 'accepted'] += 1
    print(f"Matched {totals['rejected']} rejected and {totals['accepted']} accepted extension "
          f"controls and {totals['failed']} isolated native failures.", file=sys.stderr)


def leaf_controls(args):
    # The CA probe normalizes only key and common-name addresses. Leaves
    # also own linked SAN entries. Compare exact addresses and all bytes
    # with the same allocator and workspace in both builds.
    for model in ('pxa255', 'pxa270'):
        before = ExtensionDecode(args.baseline, args.nm, model, False)
        after = ExtensionDecode(args.candidate, args.nm, model, True)
        before.normalize_heap = after.normalize_heap = False
        for path in args.leaf:
            der = path.read_bytes()
            for skew in range(4):
                expected, old = before.run(der, skew)
                got, new = after.run(der, skew)
                assert expected[0] == 0 and got == expected
                assert new['extensions'] == len(fixture(der)[0]) > 0
                failed, stats = after.run(der, skew, fail_extensions=True)
                assert stats['extension_calls'] == 1 and not stats['extensions']
                assert failed == expected
                if not skew:
                    print(model, len(der), 'byte leaf', new['extensions'], 'extensions',
                          old['guest'], '->', new['guest'], 'guest instructions',
                          old['native'], '->', new['native'], 'ARM instructions', file=sys.stderr)


def main():
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('trust', type=Path, nargs='+', help='Benchmark PEM bundles from 2020 to 2040')
    parser.add_argument('--leaf', type=Path, action='append', help='Also compare a DER leaf')
    args = parser.parse_args()
    probe['compare'](args, lambda path, nm, model:
                     ExtensionDecode(path, nm, model, path == args.candidate))
    extension_controls(args)
    if args.leaf:
        leaf_controls(args)


if __name__ == '__main__':
    main()
