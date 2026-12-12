#!/usr/bin/env python3
"""Time paired RSA-65537 batches in two resource orders per board. Run from the repo root."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import runpy
import statistics
import subprocess
import sys
import time
from types import SimpleNamespace

BENCH = Path('library/bench').resolve()
sys.path[:0] = [str(BENCH), 'scripts']
import results
from release_common import digest, native, resources, sha

RUNNER = runpy.run_path(str(BENCH / 'run-emulator.py'))
BUILDS = ('baseline', 'candidate')
BOARDS = {'e2': 'Tungsten E2', 'tx': 'Palm TX'}
COUNTS = {2048: 64, 3072: 32, 4096: 16}

# Match the vector layout and timing boundaries of the RSA squaring study.
BATCH = r'''
#include "bench_vectors.inc"

static int Batch(BenchContext *context, UInt16 bits, UInt16 count, UInt32 *elapsed)
{
    const UInt8 *v = bits == 2048 ? kRsa2048 : bits == 3072 ? kRsa3072 : kRsa4096;
    UInt16 width = bits / 8;
    UInt8 *r = context->request;
    MemSet(r, sizeof(context->request), 0);
    r[0] = PALM_TLS_ARMLET_VERSION;
    r[1] = width / 4;
    r[3] = PALM_TLS_ARMLET_COMMAND_RSA_PUBLIC_65537;
    MemMove(r + PALM_TLS_ARMLET_LEFT_OFFSET, v, width);
    MemMove(r + PALM_TLS_ARMLET_RIGHT_OFFSET, v + width, width);
    r[PALM_TLS_ARMLET_OUTPUT_OFFSET + width] = 0xa5;
    MemMove(context->record, r, sizeof(context->request));
    MemMove(context->record + PALM_TLS_ARMLET_OUTPUT_OFFSET, v + 2 * width, width);
    UInt32 start = context->clock();
    for (UInt16 j = 0; j < count; j++)
        if (context->invoke(context) != width / 2) return 0;
    *elapsed = context->clock() - start;
    return MemCmp(r, context->record, sizeof(context->request)) == 0;
}

'''

PAIRS = r'''
    void *entries[2] = {context->entry, second};
    UInt32 elapsed;
    char row[80];
    if (!second || second == entries[0] ||
        (((UInt32)entries[0] | (UInt32)second) & 3U)) goto done;
    if (!Emit(database, "# aligned armc 1 and 2\n")) goto done;
    for (UInt16 bits = 2048; bits <= 4096; bits += 1024) {
        UInt16 count = bits == 2048 ? 64 : bits == 3072 ? 32 : 16;
        StrPrintF(row, "RSA-%u", bits);
        Show(row);
        for (i = 0; i < 2; i++) {
            context->entry = entries[i];
            if (!Batch(context, bits, 1, &elapsed)) goto done;
        }
        for (i = 0; i < 10; i++) {
            UInt16 slot = (i ^ (i >> 1)) & 1;
            context->entry = entries[slot];
            if (!Batch(context, bits, count, &elapsed) || !elapsed) goto done;
            StrPrintF(row, "rsa%u_armc%u,%u,%u,%lu,%u,0\n",
                      bits, slot + 1, i / 2, count, elapsed, SysTicksPerSecond());
            if (!Emit(database, row)) goto done;
        }
    }
'''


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
    assert len(data) == 3 * (bits // 8)
    return f'static const unsigned char kRsa{bits}[] = {{' + ','.join(map(str, data)) + '};\n'


def build(out, images):
    out.mkdir(parents=True)
    palm = (BENCH / 'palm.c').read_text()
    palm = palm[:palm.index('static int EngineRow(')] + BATCH + palm[palm.index('UInt32 PilotMain('):]
    palm = palm.replace('Char alignment[32];', 'MemHandle extra = 0; void *second = NULL;')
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
    vectors = out / 'bench_vectors.inc'
    vectors.write_text(''.join(map(vector, COUNTS)))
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
    subprocess.run(['make', '-s', '-C', BENCH, '-f', '-', 'BUILD=' + str(out),
                    '-o', out / 'armc0001.bin', '-o', vectors, app], input=rule, text=True, check=True)


def verify(app, images):
    data = app.read_bytes()
    entries = resources(data)
    for i, image in enumerate(images, 1):
        assert entries.pop((b'armc', i)) == image
        assert data.count(image) == 1 and data.index(image) % 4 == 0
    return entries


def check(text):
    assert text.endswith('# complete v1\n') and '# aligned armc 1 and 2\n' in text
    rows = list(csv.DictReader(line for line in text.splitlines() if not line.startswith('#')))
    assert len(rows) == 30
    for i, row in enumerate(rows):
        bits = tuple(COUNTS)[i // 10]
        slot = (1, 2, 2, 1)[(i % 10) % 4]
        assert row['case'] == f'rsa{bits}_armc{slot}' and int(row['sample']) == (i % 10) // 2
        assert int(row['iterations']) == COUNTS[bits] and int(row['elapsed']) > 0
        assert (row['frequency'], row['bytes_per_op']) == ('100', '0')
    return rows


def write_csv(path, rows):
    with path.open('w') as stream:
        writer = csv.DictWriter(stream, list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    return digest(path)


def summary(rows):
    for board in BOARDS:
        for bits in COUNTS:
            samples = {label: [] for label in BUILDS}
            for row in rows:
                if (row['board'], row['bits']) == (board, bits):
                    samples[row['build']].append(row['elapsed_ticks'] * 1000 /
                                                 row['frequency'] / row['iterations'])
            a, b = samples.values()
            assert len(a) == len(b) == 10
            before, after = statistics.median(a), statistics.median(b)
            yield dict(board=board, bits=bits, baseline_ms=f'{before:.6f}', candidate_ms=f'{after:.6f}',
                       change_percent=f'{100 * (after / before - 1):+.2f}',
                       faster=sum(y < x for x, y in zip(a, b)), tied=sum(y == x for x, y in zip(a, b)),
                       slower=sum(y > x for x, y in zip(a, b)))


def other_emulators():
    # Give a running benchmark a chance to finish. Record contention
    # instead of dropping pairs from a busy host.
    for _ in range(20):
        state = subprocess.run(['pgrep', '-x', 'cp-uarm'], capture_output=True)
        if state.returncode == 1:
            return 0
        state.check_returncode()
        time.sleep(0.25)
    return len(state.stdout.split())


def execute(work, before, after, mode):
    images = (native(before.read_bytes()), native(after.read_bytes()))
    assert images[0] != images[1]
    report = {'mips': 100, 'library_sha256': {b: digest(lib) for b, lib in zip(BUILDS, (before, after))},
              'armc_sha256': {b: sha(img) for b, img in zip(BUILDS, images)},
              'vectors_sha256': sha(''.join(map(vector, COUNTS)).encode()), 'apps': [], 'runs': []}
    apps = []
    reference = None
    for index in range(2):
        out = work / f'app-{index + 1}'
        slots = images[::-1] if index else images
        app = out / 'PalmTLSBench.prc'
        if mode in ('all', 'prepare'):
            build(out, slots)
        assert digest(out / 'bench_vectors.inc') == report['vectors_sha256']
        other = verify(app, slots)
        if reference is None:
            reference = other
        assert other == reference
        apps.append(app)
        report['apps'].append({'run': index + 1, 'armc1': BUILDS[index], 'armc2': BUILDS[1 - index],
                               'app_sha256': digest(app), 'code_sha256': sha(other[b'code', 1]),
                               'armc_offsets': [app.read_bytes().index(img) for img in slots]})
    if mode == 'prepare':
        return

    emulator = Path(os.environ['CP_UARM'])
    sessions = {b: Path(os.environ[b.upper() + '_SESSION']) for b in BOARDS}
    report['emulator_sha256'] = digest(emulator)
    report['sessions_sha256'] = {b: digest(path) for b, path in sessions.items()}
    rows = []
    run = RUNNER['run']
    run.__globals__['load'] = check
    for board, index in [('e2', 0), ('tx', 0), ('tx', 1), ('e2', 1)]:
        folder = work / f'{board}-{index + 1}'
        app = apps[index]
        if mode != 'check':
            other_count = other_emulators()
            run(SimpleNamespace(output=folder, prc=app, library=None, handshake=False,
                                emulator=emulator, session=sessions[board],
                                handshake_fixture=None, network=False, device='auto', mips=100, timeout=100))
            (folder / 'other-emulators.txt').write_text(str(other_count) + '\n')
        meta = json.loads((folder / 'metadata.json').read_text())
        assert meta['prc_sha256'] == digest(app) == digest(folder / app.name)
        assert meta['arm_image_sha256'] == report['armc_sha256'][BUILDS[index]]
        assert meta['emulator_sha256'] == digest(emulator) and meta['mips'] == 100
        assert meta['session_sha256'] == digest(sessions[board]) and not meta['library_sha256']
        assert f'device: {BOARDS[board]}\n' in (folder / 'emulator.log').read_text()
        raw = results.extract(folder / 'databases.zip')
        assert raw == (folder / 'results.csv').read_text()
        report['runs'].append({'board': board, 'run': index + 1, 'aligned_in_guest': True,
                               'other_emulators_at_launch': int((folder / 'other-emulators.txt').read_text()),
                               'database_zip_sha256': digest(folder / 'databases.zip'),
                               'results_sha256': digest(folder / 'results.csv')})
        for i, row in enumerate(check(raw)):
            slot = row['case'].split('_')[1]
            label = report['apps'][index][slot]
            rows.append(dict(board=board, run=index + 1, position=i, build=label, slot=slot,
                             bits=tuple(COUNTS)[i // 10], pair=int(row['sample']),
                             iterations=int(row['iterations']), elapsed_ticks=int(row['elapsed']),
                             frequency=int(row['frequency'])))
        print(board, index + 1, 'verified 30 batches', flush=True)
    report['paired_samples_csv_sha256'] = write_csv(work / 'paired-samples.csv', rows)
    report['paired_summary_csv_sha256'] = write_csv(work / 'paired-summary.csv', list(summary(rows)))
    (work / 'paired-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print((work / 'paired-summary.csv').read_text())


if __name__ == '__main__':
    os.umask(0o077)
    if not __debug__:
        raise SystemExit('Keep Python assertions enabled for verification')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path, help='private directory for build, backups and results')
    parser.add_argument('before', type=Path, help='baseline PalmTLSArm.prc')
    parser.add_argument('after', type=Path, help='candidate PalmTLSArm.prc')
    parser.add_argument('--mode', choices=('prepare', 'run', 'check', 'all'), default='all',
                        help='prepare builds the apps, run times them, check revalidates saved sessions')
    args = parser.parse_args()
    execute(args.work.resolve(), args.before, args.after, args.mode)
