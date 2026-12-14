#!/usr/bin/env python3
"""Compare linked ParseCert and verify native distinguished name hashes and fields."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import runpy
import struct
import sys

previous = Path(__file__).resolve().parents[1] / '2026-12-14-arm-extensions/count-decode.py'
ext = runpy.run_path(str(previous))
probe, tlv, contents = ext['probe'], ext['tlv'], ext['contents']
from crypto_oracle_test import ERROR, LEFT, OUTPUT, SUCCESS

NAME = 27
SCRATCH_END = OUTPUT + 36 + 32 * 8


def names(der):
    """Read issuer and subject from intact fixtures and rebuild with replacement Names."""
    (tag, cert), = contents(der)
    (tbs_tag, tbs), *signature = contents(cert)
    assert tag == tbs_tag == 0x30
    fields = [tlv(*part) for part in contents(tbs)]
    pos = 2 + int(fields[0][0] == 0xa0)  # optional version, serial, signature

    def rebuild(issuer, subject):
        items = fields.copy()
        items[pos], items[pos + 2] = issuer, subject
        return tlv(tag, tlv(tbs_tag, b''.join(items)) + b''.join(tlv(*part) for part in signature))

    return fields[pos], fields[pos + 2], rebuild


def expected_table(name):
    # Independently re-encode the attributes, deriving offsets from the
    # lengths of their suffixes. Only run this on native success.
    (tag, body), = contents(name)
    assert tag == 0x30 and tlv(tag, body) == name
    header = len(name) - len(body)
    encoded, rows = b'', []
    for kind, rdn in contents(body):
        (seq, attr), = contents(rdn)
        (oid_tag, oid), (value_tag, value) = contents(attr)
        assert (kind, seq, oid_tag) == (0x31, 0x30, 6)
        assert 3 <= len(oid) <= 255 and oid[-1] < 128
        assert value_tag in (0x13, 0x16, 0x0c, 0x14, 0x1c, 0x1e, 3)
        assert value_tag != 0x0c or value.isascii()
        tail = tlv(value_tag, value)
        encoded += tlv(kind, tlv(seq, tlv(oid_tag, oid) + tail))
        end = header + len(encoded)
        rows.append(struct.pack('>HBBHH', end - len(tail) - len(oid), len(oid),
                                value_tag, end - len(value), len(value)))
    assert encoded == body and len(rows) <= 32
    return hashlib.sha256(name).digest() + struct.pack('>HH', header, len(rows)) + b''.join(rows)


class NameDecode(ext['ExtensionDecode']):
    def __init__(self, build, nm, model, native_names):
        # The baseline already uses both the outer template and extensions.
        super().__init__(build, nm, model, candidate=True)
        self.native_names = native_names

    def call_armlet(self, req):
        if req[3] != NAME:
            return super().call_armlet(req)
        self.calls[NAME] += 1
        assert self.native_names and self.calls[NAME] <= 2
        assert req[:LEFT] == bytes([1, 0, 0, NAME])
        addr, size = struct.unpack_from('>II', req, LEFT)
        assert 2 <= size <= 32767 and self.start <= addr <= self.end - size
        name = bytes(self.cpu.mem_read(addr, size))
        self.inputs.append(name)
        if self.fail_native or self.calls[NAME] == self.fail_name:
            req[OUTPUT:] = b'\xa5' * (len(req) - OUTPUT)
            return ERROR
        before = bytes(req)
        self.region = addr, addr + size
        try:
            status = self.arm.invoke(req)
        finally:
            self.region = None
        assert status in (SUCCESS, ERROR)
        assert req[:OUTPUT] == before[:OUTPUT] and req[SCRATCH_END:] == before[SCRATCH_END:]
        if status == SUCCESS:
            table = expected_table(name)
            assert req[OUTPUT:OUTPUT + len(table)] == table
            self.decoded_names += 1
            self.attributes += (len(table) - 36) // 8
        return status

    def run(self, der, skew=0, enabled=True, fail_native=False, fail_size=None,
            fail_extensions=False, fail_name=0):
        self.inputs, self.fail_name = [], fail_name
        self.decoded_names = self.attributes = 0
        outcome, metrics = super().run(der, skew, enabled, fail_native, fail_size, fail_extensions)
        metrics.update(name_calls=self.calls[NAME], names=self.decoded_names, rdns=self.attributes)
        if self.native_names and enabled and not fail_native and not fail_size and der in self.roots:
            issuer, subject, _ = names(der)
            assert self.inputs == ([subject] if issuer == subject else [issuer, subject])
            assert self.decoded_names == len(self.inputs) - bool(fail_name)
        return outcome, metrics


def name_variants():
    def attribute(key, tag, value):
        return tlv(0x30, tlv(6, bytes([0x55, 4, key])) + tlv(tag, value))

    cn = attribute(3, 12, b'PalmTLS')
    country = attribute(6, 0x13, b'US')
    unit = tlv(0x31, attribute(11, 12, b'ARM'))
    yield 'empty', b'', True
    yield 'three RDNs', tlv(0x31, country) + unit + tlv(0x31, cn), True
    yield 'multi-valued SET', tlv(0x31, country + cn), False
    yield 'UTF-8', tlv(0x31, attribute(3, 12, 'Montréal'.encode())), False
    yield 'invalid UTF-8', tlv(0x31, attribute(3, 12, b'\xc3(')), False
    for count in (32, 33):
        yield f'{count} RDNs', unit * (count - 1) + tlv(0x31, cn), count <= 32
    # Cross the standalone SHA-256 request's 503-byte limit.
    yield 'long name', tlv(0x31, attribute(11, 12, b'x' * 60)) * 8, True
    for tag, value in ((0x13, b'Print'), (0x16, b'IA5'), (0x14, b'T61'),
                       (0x1c, b'\0\0\0A'), (0x1e, b'\0B'), (3, b'\0\xff')):
        yield f'tag {tag}', tlv(0x31, attribute(45 if tag == 3 else 3, tag, value)), True
    # Structural success still leaves BIT STRING restrictions to GetRDN.
    for key, value in ((3, b'\0X'), (45, b'\x01\xfe'), (45, b'\0'), (45, b'')):
        yield f'BIT STRING {key} {value!r}', tlv(0x31, attribute(key, 3, value)), True
    yield 'empty SET', tlv(0x31, b''), False
    yield 'missing value', tlv(0x31, tlv(0x30, tlv(6, b'\x55\x04\x03'))), False
    yield 'trailing byte', tlv(0x31, cn + b'!'), False
    yield 'bad OID', tlv(0x31, attribute(0x80, 12, b'bad')), False
    yield 'unsupported tag', tlv(0x31, attribute(3, 4, b'bad')), False
    for index in (1, 3, 5, 10):  # SET, SEQUENCE, OID and value lengths
        for delta in (-1, 1):
            item = bytearray(tlv(0x31, cn))
            item[index] += delta
            yield f'length {index} {delta:+d}', bytes(item), False


def controls(args):
    old = NameDecode(args.baseline, args.nm, 'pxa255', False)
    new = NameDecode(args.candidate, args.nm, 'pxa255', True)
    old.disable_counts()
    new.disable_counts()
    totals = Counter()

    def compare(kind, case, sample, skew, **kwargs):
        expected, _ = old.run(sample, skew)
        got, stats = new.run(sample, skew, **kwargs)
        assert got[0] == expected[0], (kind, case, got[0], expected[0])
        if not got[0]:
            assert got == expected, (kind, case)
        totals[kind, 'rejected' if got[0] else 'accepted'] += 1
        return stats

    for path in args.trust:
        der = probe['read_roots'](path)[0]
        issuer, subject, rebuild = names(der)
        assert rebuild(issuer, subject) == der and issuer == subject
        for skew in range(4):
            stats = compare('name failure', path, der, skew, fail_name=1)
            assert stats['name_calls'] == 1 and not stats['names']
            assert stats['x509_success'] and stats['extensions']
        for n, (case, body, native) in enumerate(name_variants()):
            name = tlv(0x30, body)
            stats = compare('name', case, rebuild(name, name), n % 4)
            assert stats['name_calls'] == 1 and stats['names'] == int(native), (case, stats)
        # Repeat the previous extension controls with both decoders enabled.
        entries, replace = ext['fixture'](der)
        for n, (case, container, count) in enumerate(ext['variants'](entries)):
            stats = compare('extension', case, replace(container), n % 4)
            if count is not None:
                assert stats['extension_calls'] == 1 and stats['extensions'] == count, (case, stats)
        if entries:
            for skew in range(4):
                stats = compare('extension failure', path, der, skew, fail_extensions=True)
                assert stats['names'] == stats['extension_calls'] == 1 and not stats['extensions']
    for kind in ('name', 'extension', 'name failure', 'extension failure'):
        print(f"Matched {totals[kind, 'rejected']} rejected and "
              f"{totals[kind, 'accepted']} accepted {kind} controls.", file=sys.stderr)


def other_certificates(args):
    for model in ('pxa255', 'pxa270'):
        old = NameDecode(args.baseline, args.nm, model, False)
        new = NameDecode(args.candidate, args.nm, model, True)
        # Compare exact guest pointers and all live heap bytes, including SANs.
        old.normalize_heap = new.normalize_heap = False
        for path in args.leaf + args.intermediate:
            der = path.read_bytes()
            for skew in range(4):
                reference, a = old.run(der, skew)
                got, b = new.run(der, skew)
                assert reference[0] == 0 and got == reference, (path, reference[0], got[0])
                assert b['names'] == 2 and new.inputs == list(names(der)[:2])
                if all(len(name) <= 503 for name in new.inputs):
                    assert a['calls'] == b['calls']
                for index in (1, 2):
                    failed, stats = new.run(der, skew, fail_name=index)
                    assert stats['names'] == 1 and failed == reference, (path, index)
                failed, stats = new.run(der, skew, fail_extensions=True)
                assert stats['extension_calls'] == 1 and not stats['extensions']
                assert failed == reference
                if not skew:
                    print(model, path.name, len(der), 'bytes', b['rdns'], 'RDNs',
                          a['calls'], '->', b['calls'], 'calls',
                          a['guest'], '->', b['guest'], 'guest instructions',
                          a['native'], '->', b['native'], 'ARM instructions', file=sys.stderr)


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
                     NameDecode(path, nm, model, path == args.candidate))
    controls(args)
    if args.leaf or args.intermediate:
        other_certificates(args)


if __name__ == '__main__':
    main()
