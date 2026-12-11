#!/usr/bin/env python3
"""Time the existing mapped P-256 cases with fixed-size Palm batches."""
import argparse
import os
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

bench = Path('library/bench').resolve()
sys.path.insert(0, str(bench))
import results

CASES = {'p256_fixed_affine': 256, 'p256_general_affine': 128}
runner = runpy.run_path(str(bench / 'run-emulator.py'))


def build(out, prc):
    out.mkdir(parents=True)
    source = (bench / 'bench.c').read_text()
    start = source.index('    {"multiply_256"')
    end = source.index('};', start)
    selected = [line for line in source[start:end].splitlines()
                if any('"' + name + '"' in line for name in CASES)]
    assert len(selected) == 2
    source = source[:start] + '\n'.join(selected) + '\n' + source[end:]
    start = source.index('    for (;;) {', source.index('int BenchRun('))
    end = source.index('    for (sample', start)
    source = source[:start] + '    (void)target;\n    count = test->kind == fixed ? 256 : 128;\n' + source[end:]
    (out / 'bench.c').write_text(source)
    arm = out / 'armc0001.bin'
    arm.write_bytes(runner['native_image'](prc))
    rule = (bench / 'Makefile').read_text() + '''
$(BUILD)/bench.o: $(BUILD)/bench.c $(BUILD)/bench_vectors.inc
	$(CC) $(CFLAGS) -c $< -o $@
'''
    app = out / 'PalmTLSBench.prc'
    subprocess.run(['make', '-C', bench, '-f', '-', 'BUILD=' + str(out), '-o', arm, app],
                   input=rule, text=True, check=True)
    subprocess.run(['node', bench / 'validate-armlet.mjs', app, arm], check=True)
    return app


def check(text):
    expected = results.EXPECTED_CASES
    try:
        results.EXPECTED_CASES = set(CASES)
        rows = results.load(text)
    finally:
        results.EXPECTED_CASES = expected
    # palm.c may append optional engine checks when the session already
    # contains a library. The native tests use the app's own ARM resource.
    assert all(name in CASES or name.startswith(('tls12_', 'tls13_')) for name in rows)
    rows = {name: rows[name] for name in CASES}
    for name, samples in rows.items():
        assert len(samples) == 5
        assert all((r['iterations'], r['frequency'], r['bytes_per_op']) == (CASES[name], 100, 0)
                   for r in samples)
    return rows


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('prc', type=Path)
    parser.add_argument('boards', nargs='+', choices=('e2', 'tx'))
    args = parser.parse_args()
    app = build(args.output.resolve() / 'app', args.prc)
    run = runner['run']
    run.__globals__['load'] = check
    counts = {'e2': 0, 'tx': 0}
    for board in args.boards:
        counts[board] += 1
        folder = args.output / f'{board}-{counts[board]}'
        assert subprocess.run(['pgrep', '-x', 'cp-uarm'], check=False).returncode == 1
        run(SimpleNamespace(output=folder, prc=app, library=None, handshake=False,
                            emulator=Path(os.environ['CP_UARM']), session=Path(os.environ[board.upper() + '_SESSION']),
                            handshake_fixture=None, network=False, device='auto', mips=100, timeout=100))
        raw = results.extract(folder / 'databases.zip')
        assert raw == (folder / 'results.csv').read_text()
        print({k: [r['elapsed'] for r in v] for k, v in check(raw).items()}, flush=True)
