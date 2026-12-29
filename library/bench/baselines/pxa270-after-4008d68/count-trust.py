#!/usr/bin/env python3
"""Compare two native-date builds using the existing linked TLS 1.3 probes."""
import argparse
import csv
from pathlib import Path
import runpy
import sys

base = Path(__file__).resolve().parents[1]
trust = runpy.run_path(str(base / '2026-12-14-arm-native-trust/count-decode.py'))
DateDecode = trust['DateDecode']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'candidate', 'nm', 'bundle'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('keep assertions enabled')
    roots = trust['probe']['read_roots'](args.bundle)
    assert len(roots) == 32
    out = csv.writer(sys.stdout, lineterminator='\n')
    out.writerow(['cpu', 'operation', 'anchors', 'guest_before', 'guest_after',
                  'arm_before', 'arm_after'])
    for cpu in ('pxa255', 'pxa270'):
        images = [DateDecode(path, args.nm, cpu, True)
                  for path in (args.baseline, args.candidate)]
        for count in (1, 8, 32):
            guest, native = [0, 0], [0, 0]
            for i, der in enumerate(roots[:count]):
                results = []
                for j, image in enumerate(images):
                    result, stats = image.run(der, i % 4)
                    assert result[0] == 0 and stats['dates_verified'] == 1
                    guest[j] += stats['guest']
                    native[j] += stats['native']
                    results.append(result)
                assert results[0] == results[1]
            out.writerow([cpu, 'import', count, *guest, *native])
            for j, image in enumerate(images):
                valid, (guest[j], native[j]) = image.cache([trust['WINDOW']] * count)
                assert valid and image.cache_status == trust['SUCCESS']
            out.writerow([cpu, 'cache', count, *guest, *native])

        # The benchmark expects native success on measured roots. Use
        # fresh probes for forced fallback on those same certificates.
        images = [DateDecode(path, args.nm, cpu, True)
                  for path in (args.baseline, args.candidate)]
        for image in images:
            image.disable_counts()
        for clock, window, valid in trust['date_cases']():
            sample = trust['change_dates'](roots[0], window)
            for image in images:
                image.clock(clock)
                reference, _ = image.run(sample, enabled=False)
                assert (reference[0] == 0) == valid
                for fail in (False, True):
                    result, stats = image.run(sample, fail_import=fail)
                    assert result[0] == reference[0] and (not valid or result == reference)
                    assert stats['dates_verified'] == int(valid and not fail)
                    assert image.cache([window], fail=fail)[0] == valid
                assert image.cache([window], enabled=False)[0] == valid


if __name__ == '__main__':
    main()
