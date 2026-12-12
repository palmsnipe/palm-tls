#!/usr/bin/env python3
"""Time paired ChaCha20-Poly1305 records in both resource orders."""
import argparse
import csv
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
OPERATIONS = ('chacha_seal_512', 'chacha_seal_16384', 'chacha_open_16384')
ITERATIONS = (1024, 128, 128)
LENGTHS = (512, 16384, 16384)

BATCH = r'''
#include "bench_vectors.inc"

static void PutBig32(UInt8 *p, UInt32 value)
{
    p[0] = (UInt8)(value >> 24);
    p[1] = (UInt8)(value >> 16);
    p[2] = (UInt8)(value >> 8);
    p[3] = (UInt8)value;
}

static int Batch(BenchContext *context, UInt16 op, UInt16 count, UInt32 *elapsed)
{
    UInt8 *r = context->request;
    UInt8 *left = r + PALM_TLS_ARMLET_LEFT_OFFSET;
    UInt8 *state = left + PALM_TLS_ARMLET_CHACHA_STATE_OFFSET;
    UInt8 *tag = left + PALM_TLS_ARMLET_CHACHA_TAG_OFFSET;
    /* The extra 16 bytes in record fit 13 AAD bytes and up to 3 bytes of padding. */
    UInt8 *src = context->record + (-(UInt32)context->record & 3U);
    UInt8 *dst = src + BENCH_RECORD_BYTES;
    UInt8 *aad = dst + BENCH_RECORD_BYTES;
    UInt16 length = op == 0 ? 512 : 16384;
    Boolean decrypt = op == 2;
    const UInt8 *expectedTag = op == 0 ? kTag512 : kTag16384;
    if (((UInt32)src | (UInt32)dst | (UInt32)aad) & 3U) return 0;

    MemSet(r, sizeof(context->request), 0);
    r[0] = PALM_TLS_ARMLET_VERSION;
    r[3] = PALM_TLS_ARMLET_COMMAND_CHACHA_POLY;
    left[PALM_TLS_ARMLET_CHACHA_DECRYPT_OFFSET] = decrypt;
    PutBig32(left + PALM_TLS_ARMLET_CHACHA_INPUT_OFFSET, (UInt32)src);
    PutBig32(left + PALM_TLS_ARMLET_CHACHA_OUTPUT_OFFSET, (UInt32)dst);
    PutBig32(left + PALM_TLS_ARMLET_CHACHA_LENGTH_OFFSET, length);
    PutBig32(left + PALM_TLS_ARMLET_CHACHA_AAD_OFFSET, (UInt32)aad);
    PutBig32(left + PALM_TLS_ARMLET_CHACHA_AAD_LENGTH_OFFSET, 13);
    UInt8 *plain = decrypt ? dst : src;
    UInt8 *cipher = decrypt ? src : dst;
    for (UInt16 i = 0; i < 13; i++) aad[i] = (UInt8)i;
    if (decrypt) {
        MemMove(src, kCiphertext, length);
        MemMove(tag, expectedTag, 16);
    } else {
        for (UInt16 i = 0; i < length; i++) src[i] = (UInt8)i;
    }
    MemSet(dst, length, 0xa5);
    UInt32 start = context->clock();
    for (UInt16 j = 0; j < count; j++) {
        /* The ARMlet wipes the 64-byte state copy on every invocation. */
        MemMove(state, kState, sizeof(kState));
        if (context->invoke(context) != PALM_TLS_ARMLET_SUCCESS) return 0;
    }
    *elapsed = context->clock() - start;
    for (UInt16 i = 0; i < 64; i++) if (state[i] != 0) return 0;
    for (UInt16 i = 0; i < 13; i++) if (aad[i] != (UInt8)i) return 0;
    for (UInt16 i = 0; i < length; i++) if (plain[i] != (UInt8)i) return 0;
    return MemCmp(cipher, kCiphertext, length) == 0 && MemCmp(tag, expectedTag, 16) == 0;
}

'''

PAIRS = r'''
    void *entries[2] = {context->entry, second};
    UInt32 elapsed;
    char row[80];
    if (!second || second == entries[0] ||
        (((UInt32)entries[0] | (UInt32)second) & 3U)) goto done;
    if (!Emit(database, "# aligned armc 1 and 2\n")) goto done;
    for (UInt16 op = 0; op < 3; op++) {
        const char *name = op == 0 ? "chacha_seal_512" :
            (op == 1 ? "chacha_seal_16384" : "chacha_open_16384");
        UInt16 count = op == 0 ? 1024 : 128;
        UInt16 length = op == 0 ? 512 : 16384;
        Show(name);
        for (i = 0; i < 2; i++) {
            context->entry = entries[i];
            if (!Batch(context, op, 1, &elapsed)) goto done;
        }
        for (i = 0; i < 10; i++) {
            UInt16 slot = (i ^ (i >> 1)) & 1;
            context->entry = entries[slot];
            if (!Batch(context, op, count, &elapsed) || !elapsed) goto done;
            StrPrintF(row, "%s_armc%u,%u,%u,%lu,%u,%u\n",
                      name, slot + 1, i / 2, count, elapsed, SysTicksPerSecond(), length);
            if (!Emit(database, row)) goto done;
        }
    }
'''


def vectors():
    # Use the same deterministic records as the independent instruction probe.
    key, nonce, aad = bytes(range(32)), bytes(range(12)), bytes(range(13))
    inputs = [dict(key=key.hex(), nonce=nonce.hex(), aad=aad.hex(),
                   plaintext=(bytes(range(256)) * size).hex()) for size in (2, 64)]
    oracle = BENCH.parent / 'tests/chacha_oracle.mjs'
    short, full = json.loads(subprocess.check_output(['node', str(oracle)], input=json.dumps(inputs).encode()))
    assert short['ciphertext'] == full['ciphertext'][:512 * 2]
    state = b'expand 32-byte k' + key + bytes(4) + nonce
    values = dict(kState=b''.join(state[i:i + 4][::-1] for i in range(0, 64, 4)),
                  kCiphertext=bytes.fromhex(full['ciphertext']),
                  kTag512=bytes.fromhex(short['tag']), kTag16384=bytes.fromhex(full['tag']))
    return ''.join(f'static const unsigned char {name}[] = {{' + ','.join(map(str, data)) + '};\n'
                   for name, data in values.items())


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
    include = out / 'bench_vectors.inc'
    include.write_text(vectors())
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
                    '-o', out / 'armc0001.bin', '-o', include, app], input=rule, text=True, check=True)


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
    assert len(rows) == 10 * len(OPERATIONS)
    for i, row in enumerate(rows):
        operation = OPERATIONS[i // 10]
        slot = (1, 2, 2, 1)[(i % 10) % 4]
        assert row['case'] == f'{operation}_armc{slot}' and int(row['sample']) == (i % 10) // 2
        assert int(row['iterations']) == ITERATIONS[i // 10] and int(row['elapsed']) > 0
        assert row['frequency'] == '100' and int(row['bytes_per_op']) == LENGTHS[i // 10]
    return rows


def write_csv(path, rows):
    with path.open('w') as stream:
        writer = csv.DictWriter(stream, list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    return digest(path)


def summary(rows):
    for board in BOARDS:
        for operation in OPERATIONS:
            samples = {label: [] for label in BUILDS}
            for row in rows:
                if (row['board'], row['operation']) == (board, operation):
                    samples[row['build']].append(row['elapsed_ticks'] * 1000 /
                                                 row['frequency'] / row['iterations'])
            a, b = samples.values()
            assert len(a) == len(b) == 10
            before, after = statistics.median(a), statistics.median(b)
            yield dict(board=board, operation=operation, baseline_ms=f'{before:.6f}', candidate_ms=f'{after:.6f}',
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
              'vectors_sha256': sha(vectors().encode()), 'apps': [], 'runs': []}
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
            slot = row['case'].rsplit('_', 1)[1]
            label = report['apps'][index][slot]
            rows.append(dict(board=board, run=index + 1, position=i, build=label, slot=slot,
                             operation=OPERATIONS[i // 10], pair=int(row['sample']),
                             iterations=int(row['iterations']), bytes_per_op=int(row['bytes_per_op']),
                             elapsed_ticks=int(row['elapsed']),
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
