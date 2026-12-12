#!/usr/bin/env python3
"""Recompute ChaCha20-Poly1305 throughput from the Palm tick samples."""
import argparse
import csv
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
TICKS_PER_SECOND = 100
KIB = 2048
PASSES = ('first', 'reverse')


def rates(ticks):
    scale = KIB * TICKS_PER_SECOND
    return dict(median=scale / statistics.median(ticks),
                pooled=scale * len(ticks) / sum(ticks),
                minimum=scale / max(ticks), maximum=scale / min(ticks))


def compare(samples):
    if len(samples) != 120:
        raise ValueError('expected two passes of 60 transfers')
    expected = [(case, str(i)) for i in range(5) for case in ('cold_full', 'warm_full', 'resumed')]
    for board in ('e2', 'tx'):
        groups = {}
        for build in ('baseline', 'candidate'):
            for run in PASSES:
                rows = [s for s in samples if (s['board'], s['build'], s['run']) == (board, build, run)]
                if [(s['case'], s['sample']) for s in rows] != expected:
                    raise ValueError(f'missing or out-of-order transfers for {board} {build} {run}')
                for row in rows:
                    if (int(row['KiB_per_direction']) != KIB or
                            int(row['verified_bytes_each_way']) != KIB * 1024 or
                            int(row['session_reused']) != int(row['case'] == 'resumed')):
                        raise ValueError('incorrect size or resumption')
                groups[build, run] = rows
            groups[build, 'both'] = groups[build, 'first'] + groups[build, 'reverse']
        for direction in ('upload', 'download'):
            for run in (*PASSES, 'both'):
                result = dict(board=board, direction=direction, run=run)
                for build in ('baseline', 'candidate'):
                    ticks = [int(s[direction + '_ticks']) for s in groups[build, run]]
                    if min(ticks) <= 0:
                        raise ValueError('invalid transfer time')
                    result['samples_per_build'] = len(ticks)
                    for metric, value in rates(ticks).items():
                        result[f'{build}_{metric}_KiB_s'] = value
                for metric in ('median', 'pooled'):
                    ratio = result[f'candidate_{metric}_KiB_s'] / result[f'baseline_{metric}_KiB_s']
                    result[metric + '_change_pct'] = 100 * (ratio - 1)
                yield {k: f'{v:.2f}' if isinstance(v, float) else v for k, v in result.items()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('samples', nargs='?', type=Path, default=HERE / 'tls-bandwidth-samples.csv')
    args = parser.parse_args()
    with args.samples.open() as f:
        results = list(compare(list(csv.DictReader(f))))
    writer = csv.DictWriter(sys.stdout, list(results[0]), lineterminator='\n')
    writer.writeheader()
    writer.writerows(results)
