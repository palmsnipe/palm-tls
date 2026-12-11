#!/usr/bin/env python3
"""Compare two Full ARM images in the same guest, reversing their slots on the next launch."""
import argparse
import csv
import hashlib
import json
import os
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

BENCH = Path('library/bench').resolve()
sys.path[:0] = [str(BENCH), 'scripts']
import results
from release_common import native, resources

RUNNER = runpy.run_path(str(BENCH / 'run-emulator.py'))
BUILDS = ('baseline', 'candidate')
PAIRS = r'''
    void *entries[2] = {context->entry, second};
    UInt32 elapsed;
    char row[80];
    const BenchCase *test = NULL;
    for (i = 0; i < BenchCaseCount; i++)
        if (StrCompare(BenchCases[i].name, "p256_general_affine") == 0)
            test = &BenchCases[i];
    if (!test || !second || second == entries[0] ||
        (((UInt32)entries[0] | (UInt32)second) & 3U)) goto done;
    if (!Emit(database, "# aligned armc 1 and 2\n")) goto done;
    Show(test->name);
    for (i = 0; i < 2; i++) {
        context->entry = entries[i];
        if (!Batch(context, test, 1, &elapsed)) goto done;
    }
    for (i = 0; i < 10; i++) {
        UInt16 slot = (i ^ (i >> 1)) & 1;
        context->entry = entries[slot];
        if (!Batch(context, test, 128, &elapsed) || !elapsed) goto done;
        StrPrintF(row, "armc%u,%u,128,%lu,%u,0\n", slot+1, i/2, elapsed, SysTicksPerSecond());
        if (!Emit(database, row)) goto done;
    }
'''


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(out, images):
    out.mkdir(parents=True)
    palm = (BENCH / 'palm.c').read_text()
    # Use the original Batch implementation, including both coordinate checks.
    palm = palm[:palm.index('static int EngineRow(')] + '#include "bench.c"\n' + palm[palm.index('UInt32 PilotMain('):]
    palm = palm.replace('Char alignment[32];', "MemHandle extra = 0; void *second = NULL;")
    palm = palm.replace('context->entry = MemHandleLock(code);', '''
    context->entry = MemHandleLock(code);
    extra = DmGet1Resource('armc', 2);
    if (extra) second = MemHandleLock(extra);''')
    palm = palm[:palm.index('    /* Output and AAD')] + PAIRS + palm[palm.index('    success = Emit(database, "# complete'):]
    palm = palm.replace('done:\n    if (database)', '''done:
    if (second) MemHandleUnlock(extra);
    if (extra) DmReleaseResource(extra);
    if (database)''')
    (out / 'palm.c').write_text(palm)
    for i, image in enumerate(images, 1):
        (out / f'armc{i:04d}.bin').write_bytes(image)
    rcp = (BENCH / 'bench.rcp').read_text() + '''
DATA "armc" ID 2 "armc0002.bin"
HEX "PadR" ID 2 0x00 0x00 0x00 0x00
'''
    (out / 'pair.rcp').write_text(rcp)
    rule = (BENCH / 'Makefile').read_text().replace('$(BUILD)/bench.o ', '', 1)
    rule = rule.replace('$(ROOT)/bench/bench.rcp', '$(BUILD)/pair.rcp') + '''
$(BUILD)/palm.o: $(BUILD)/palm.c $(BUILD)/bench_vectors.inc
	$(CC) $(CFLAGS) -c $< -o $@
'''
    app = out / 'PalmTLSBench.prc'
    subprocess.run(['make', '-C', BENCH, '-f', '-', 'BUILD=' + str(out), '-o', out / 'armc0001.bin', app],
                   input=rule, text=True, check=True)
    return app


def verify(app, images):
    data = app.read_bytes()
    entries = resources(data)  # Checks each ARM resource's alignment and bounds.
    for i, image in enumerate(images, 1):
        assert entries.pop((b'armc', i)) == image
        assert data.count(image) == 1 and data.index(image) % 4 == 0
    return entries


def check(text):
    assert text.endswith('# complete v1\n') and '# aligned armc 1 and 2\n' in text
    rows = list(csv.DictReader(line for line in text.splitlines() if not line.startswith('#')))
    assert len(rows) == 10
    for i, row in enumerate(rows):
        assert row['case'] == ('armc1', 'armc2', 'armc2', 'armc1')[i % 4]
        assert int(row['sample']) == i // 2 and int(row['elapsed']) > 0
        assert (row['iterations'], row['frequency'], row['bytes_per_op']) == ('128', '100', '0')
    return rows

def execute(work, before, after, mode):
    images = (native(before.read_bytes()), native(after.read_bytes()))
    assert images[0] != images[1]
    emulator = Path(os.environ['CP_UARM'])
    sessions = {b: Path(os.environ[b.upper() + '_SESSION']) for b in ('e2', 'tx')}
    report = {'mips': 100, 'emulator_sha256': digest(emulator),
              'sessions_sha256': {b: digest(path) for b, path in sessions.items()},
              'library_sha256': {b: digest(lib) for b, lib in zip(BUILDS, (before, after))},
              'armc_sha256': {b: hashlib.sha256(img).hexdigest() for b, img in zip(BUILDS, images)},
              'apps': [], 'runs': []}
    apps = []
    reference = None
    for index in range(2):
        out = work / f'app-{index + 1}'
        slots = images[::-1] if index else images
        app = out / 'PalmTLSBench.prc'
        if mode in ('all', 'prepare'):
            build(out, slots)
        other = verify(app, slots)
        if reference is None:
            reference = other
        assert other == reference
        apps.append(app)
        report['apps'].append({'run': index + 1, 'armc1': BUILDS[index], 'armc2': BUILDS[1 - index],
                               'app_sha256': digest(app), 'code_sha256': hashlib.sha256(other[b'code', 1]).hexdigest(),
                               'armc_offsets': [app.read_bytes().index(img) for img in slots]})
    if mode == 'prepare':
        return

    rows = []
    run = RUNNER['run']
    run.__globals__['load'] = check
    for board, index in [('e2', 0), ('tx', 0), ('tx', 1), ('e2', 1)]:
        folder = work / f'{board}-{index + 1}'
        app = apps[index]
        if mode != 'check':
            assert subprocess.run(['pgrep', '-x', 'cp-uarm'], check=False).returncode == 1
            run(SimpleNamespace(output=folder, prc=app, library=None, handshake=False,
                                emulator=emulator, session=sessions[board],
                                handshake_fixture=None, network=False, device='auto', mips=100, timeout=100))
        meta = json.loads((folder / 'metadata.json').read_text())
        assert meta['prc_sha256'] == digest(app) == digest(folder / app.name)
        assert meta['arm_image_sha256'] == report['armc_sha256'][BUILDS[index]]
        assert meta['emulator_sha256'] == digest(emulator) and meta['mips'] == 100
        assert meta['session_sha256'] == digest(sessions[board]) and not meta['library_sha256']
        raw = results.extract(folder / 'databases.zip')
        assert raw == (folder / 'results.csv').read_text()
        report['runs'].append({'board': board, 'run': index + 1, 'aligned_in_guest': True,
                               'database_zip_sha256': digest(folder / 'databases.zip'),
                               'results_sha256': digest(folder / 'results.csv')})
        for i, row in enumerate(check(raw)):
            slot = row['case']
            label = report['apps'][index][slot]
            rows.append({'board': board, 'run': index + 1, 'position': i, 'build': label,
                         'slot': slot, 'pair': row['sample'], 'iterations': row['iterations'],
                         'elapsed_ticks': row['elapsed'], 'frequency': row['frequency']})
        print(board, index + 1, [(r['build'], r['elapsed_ticks']) for r in rows[-10:]], flush=True)
    samples = work / 'paired-samples.csv'
    with samples.open('w') as stream:
        writer = csv.DictWriter(stream, list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    report['paired_samples_csv_sha256'] = digest(samples)
    (work / 'paired-checks.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    os.umask(0o077)
    if not __debug__:
        raise SystemExit('Keep Python assertions enabled for verification')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--mode', choices=('prepare', 'run', 'check', 'all'), default='all')
    args = parser.parse_args()
    execute(args.work.resolve(), args.before, args.after, args.mode)
