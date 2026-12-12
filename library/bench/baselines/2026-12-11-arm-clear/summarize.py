#!/usr/bin/env python3
"""Summarize all three Palm trials from their raw timing pairs."""
import csv
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent


def compare():
    samples = {}
    for trial in ('paired', 'repeat', 'third'):
        with (HERE / f'{trial}-samples.csv').open() as stream:
            for row in csv.DictReader(stream):
                key = (row['board'], row['operation'])
                pair = (trial, row['run'], row['pair'])
                timings = samples.setdefault(key, {}).setdefault(pair, {})
                if row['build'] in timings:
                    raise ValueError('duplicate sample')
                timings[row['build']] = (int(row['elapsed_ticks']) * 1000000 /
                                         int(row['frequency']) / int(row['iterations']))

    if len(samples) != 6:
        raise ValueError('expected three operations on two models')
    for (board, op), pairs in samples.items():
        if len(pairs) != 30:
            raise ValueError('incomplete timing pairs')
        before = [p['baseline'] for p in pairs.values()]
        after = [p['candidate'] for p in pairs.values()]
        delta = [100 * (y / x - 1) for x, y in zip(before, after)]
        yield dict(board=board, operation=op,
                   baseline_us=f'{median(before):.3f}', candidate_us=f'{median(after):.3f}',
                   median_change_pct=f'{100 * (median(after) / median(before) - 1):.2f}',
                   median_pair_change_pct=f'{median(delta):.2f}',
                   faster=sum(x < 0 for x in delta), tied=delta.count(0), slower=sum(x > 0 for x in delta))


if __name__ == '__main__':
    rows = list(compare())
    writer = csv.DictWriter(sys.stdout, list(rows[0]), lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
