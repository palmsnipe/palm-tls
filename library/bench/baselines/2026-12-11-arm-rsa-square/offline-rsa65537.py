#!/usr/bin/env python3
"""Run from the repository root. Keep the output private except for the two offline CSVs."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import statistics
import subprocess
import sys
from types import SimpleNamespace

bench = Path('library/bench').resolve()
sys.path.insert(0, str(bench))
import results

runner = runpy.run_path(str(bench / 'run-emulator.py'))
bind = runpy.run_path(str(bench / 'bind-release-image.py'))['bind']
counts = {'rsa_public_2048': 64, 'rsa_public_3072': 32, 'rsa_public_4096': 16}
reference = bench / 'baselines/2026-12-08-arm-sha256/offline-metadata.json'
controls = json.loads(reference.read_text())['controls']['reference_us_per_op']
results.EXPECTED_CASES = set(counts) | set(controls)


def vector(bits):
    # Same full-width representative as count-rsa65537.py.
    half = 1 << (bits - 1)
    def operand(label):
        return int.from_bytes(hashlib.shake_256(label).digest(bits // 8), 'big') | half | 1
    modulus = operand(b'modulus')
    x = half + operand(b'representative') % (modulus - half)
    values = (x, modulus, pow(x, 65537, modulus))
    data = b''.join(((n >> offset) & 65535).to_bytes(2, 'big')
                    for n in values for offset in range(0, n.bit_length(), 16))
    if len(data) != 3 * (bits // 8):
        raise ValueError('expected all three numbers to occupy the full digit count')
    return f'static const unsigned char kRsa{bits}[] = {{' + ','.join(map(str, data)) + '};\n'


def prepare(out, baseline):
    out.mkdir(parents=True, exist_ok=False)
    for source in ('bench.c', 'palm.c'):
        shutil.copyfile(bench / source, out / source)
    patch = Path(__file__).resolve().with_suffix('.patch')
    subprocess.run(['patch', '-s', '-p3', '-i', patch], cwd=out, check=True)
    vectors = out / 'bench_vectors.inc'
    subprocess.run(['node', bench / 'generate-vectors.mjs', vectors], check=True)
    with vectors.open('a') as f:
        for bits in (2048, 3072, 4096):
            f.write(vector(bits))
    native = out / 'armc0001.bin'
    native.write_bytes(runner['native_image'](baseline))
    app = out / 'PalmTLSBench.prc'
    makefile = (bench / 'Makefile').read_text()
    makefile += '\n$(BUILD)/bench.o $(BUILD)/palm.o: $(BUILD)/%.o: $(BUILD)/%.c\n\t$(CC) $(CFLAGS) -c $< -o $@\n'
    subprocess.run(['make', '-s', '-C', bench, '-f', '-', f'BUILD={out}',
                    '-o', native, '-o', vectors, app], input=makefile, text=True, check=True)
    subprocess.run(['node', bench / 'validate-armlet.mjs', app, native], check=True)
    return app


# Actual collection order. TX candidate runs 2 and 3 were retries after
# flagged controls. Preserve both and do not filter the results by timing.
order = ('e2-baseline-1', 'tx-candidate-1', 'tx-candidate-2', 'tx-candidate-3',
         'tx-baseline-1', 'e2-candidate-1', 'e2-candidate-2', 'tx-baseline-2',
         'e2-baseline-2')


def us(row):
    return row['elapsed'] * 1e6 / row['frequency'] / row['iterations']


def summarize(out):
    times = {}
    with (out / 'offline-samples.csv').open('w') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(('board', 'build', 'run', 'controls_ok', 'case', 'sample', 'iterations', 'ticks', 'hz'))
        for session in order:
            board, label, repeat = session.split('-')
            dest = out / session
            grouped = results.load(results.extract(dest / 'databases.zip'))
            if set(grouped) != results.EXPECTED_CASES:
                raise ValueError('unexpected extra cases')
            device = {'e2': 'Tungsten E2', 'tx': 'Palm TX'}[board]
            if f'device: {device}\n' not in (dest / 'emulator.log').read_text():
                raise ValueError('wrong board session')
            ok = all(abs(statistics.median(map(us, grouped[name])) - ref) * 20 <= ref
                     for name, ref in controls.items())
            for name in sorted(grouped):
                for row in grouped[name]:
                    n, hz, ticks = row['iterations'], row['frequency'], row['elapsed']
                    if hz != 100 or (name in counts and n != counts[name]):
                        raise ValueError('unexpected sample clock or batch size')
                    writer.writerow((board, label, repeat, int(ok), name, row['sample'], n, ticks, hz))
                    times.setdefault((board, name, label), []).append(us(row))
    with (out / 'offline-summary.csv').open('w') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(('board', 'case', 'baseline_us', 'candidate_us', 'change_percent',
                         'all_candidate_us', 'all_change_percent'))
        for board in ('e2', 'tx'):
            for name in sorted(results.EXPECTED_CASES):
                a = statistics.median(times[board, name, 'baseline'])
                samples = times[board, name, 'candidate']
                b, c = statistics.median(samples[:10]), statistics.median(samples)
                writer.writerow((board, name, f'{a:.3f}', f'{b:.3f}', f'{100*(b/a-1):+.2f}',
                                 f'{c:.3f}', f'{100*(c/a-1):+.2f}'))
    print((out / 'offline-summary.csv').read_text())


def run(args):
    out = args.output.resolve()
    app = prepare(out, args.baseline)
    for label in ('baseline', 'candidate'):
        (out / f'{label}.prc').write_bytes(bind(app, getattr(args, label)))
    for session in order:
        board, label, _ = session.split('-')
        runner['run'](SimpleNamespace(
            output=out / session, emulator=args.emulator, session=getattr(args, board),
            prc=out / f'{label}.prc', library=getattr(args, label), mips=100,
            timeout=90, device='auto', handshake=False, network=False, handshake_fixture=None))
    summarize(out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('baseline', 'candidate', 'emulator', 'e2', 'tx', 'output'):
        parser.add_argument('--' + flag, type=Path, required=True)
    run(parser.parse_args())
