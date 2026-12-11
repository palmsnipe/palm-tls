#!/usr/bin/env python3
r"""Time complete AES-GCM records using two frozen production wolfSSL archives.

From the repository root, set ARCHIVES to a directory containing baseline/
and candidate/ copies of libwolfssl-tls13.a. Use a new OUT directory and
provide the emulator executable and a ready m515 image in CLOUDPILOT and
M515_SESSION. Node's crypto module generates the independent record oracle.

    script=library/bench/baselines/2026-12-10-dragonball-ghash-p256/record-bench.py
    for build in baseline candidate; do
        dir="$OUT/$build"
        python3 "$script" build "$ARCHIVES/$build/libwolfssl-tls13.a" "$dir"
        python3 "$script" run --emulator "$CLOUDPILOT" --session "$M515_SESSION" \
            --dragonball-overclock 1 --prc "$dir/PalmTLSKeyExchangeBench.prc" \
            --output "$dir/run"
    done
    python3 "$script" collect "$OUT"

Only record-samples.csv and record-provenance.json are intended for publication.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import runpy
from statistics import median
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
SAMPLES, BATCH = 5, 6
FOOTER = '# complete aes-gcm-1024-v1'
CASES = ('aes_gcm_encrypt', 'aes_gcm_decrypt')
PRC = 'PalmTLSKeyExchangeBench.prc'


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def vectors():
    # Public test data. Record header includes the 16-byte authentication tag.
    return subprocess.check_output(['node', '-e', '''
        const crypto = require('node:crypto');
        const [samples, batch] = process.argv.slice(1).map(Number);
        const key = crypto.createHash('sha256').update('PalmTLS AES-GCM test').digest().subarray(0, 16);
        const aad = Buffer.from([23, 3, 3, 4, 16]);
        const plaintext = Buffer.from(Array.from({length: 1024}, (_, i) => (i * 61 + 7) & 255));
        const bytes = b => '{' + [...b].join(',') + '}';
        console.log('enum { SAMPLES = %d, BATCH = %d };', samples, batch);
        for (const [name, value] of Object.entries({key, plaintext, aad}))
            console.log('static const UInt8 %s[] __attribute__((aligned(4))) = %s;', name, bytes(value));
        console.log('static const Record records[] __attribute__((aligned(4))) = {');
        for (let i = 0; i < samples * batch; ++i) {
            const iv = Buffer.alloc(12);
            iv.writeUInt32BE(i + 1, 8);
            const aes = crypto.createCipheriv('aes-128-gcm', key, iv);
            aes.setAAD(aad);
            const ct = Buffer.concat([aes.update(plaintext), aes.final()]);
            console.log('{%s,%s,%s},', bytes(iv), bytes(ct), bytes(aes.getAuthTag()));
        }
        console.log('};');
    ''', str(SAMPLES), str(BATCH)], text=True)


def build(archive, output):
    output.mkdir(parents=True, exist_ok=True)
    (output / 'record-vectors.inc').write_text(vectors())
    # Reuse the existing standalone app's database, display marker and startup.
    app = (BENCH / 'key-exchange.c').read_text()
    definitions = app[app.index('#define RESULT_NAME'):app.index('typedef struct')]
    interface = app[app.index('void *WolfPalmMalloc('):app.index('static Boolean P256(')]
    pilot = app[app.index('UInt32 PilotMain('):].replace('# complete key-exchange-v3', FOOTER)
    if FOOTER not in pilot:
        raise ValueError('Tkxb completion marker changed')
    source = '#include <PalmOS.h>\n' + definitions + interface
    (output / 'record.c').write_text(source + (HERE / 'record-bench.c').read_text() + '\n' + pilot)
    # The standalone app discards globals. wolfSSL's AES prefetch sentinel
    # is a zero word, never written (AesEncrypt_C explicitly excludes it).
    linker = (BENCH.parents[1] / 'apps/tls-tester/toolchain/linker.lkr').read_text()
    (output / 'record.lkr').write_text(linker.replace(
        '.text : {', '.text : {\n        *(.bss.always_prefetch)'))
    extension = output / 'record.mk'
    extension.write_text('$(BUILD)/record.o: $(BUILD)/record.c $(BUILD)/record-vectors.inc FORCE\n'
                         '\t$(CC) $(KX_FLAGS) -c $< -o $@\n')
    objects = ' '.join(str(output / name) for name in ('record.o', 'startup.o'))
    subprocess.run(['make', '-C', str(BENCH), '-f', 'Makefile', '-f', str(extension),
                    f'BUILD={output}', f'LINKER={output / "record.lkr"}',
                    f'KX_ARCHIVE={archive}', f'KX_OBJECTS={objects}',
                    'key-exchange'], check=True)
    hashes = {name: sha256(output / name) for name in ('record-vectors.inc', 'record.o', PRC)}
    hashes['libwolfssl-tls13.a'] = sha256(archive)
    (output / 'fixture.json').write_text(json.dumps(hashes, indent=2) + '\n')


def collect(root):
    """Check both exported databases against the timed inputs and write portable evidence."""
    sys.path.insert(0, str(BENCH))
    import key_exchange_results as kx
    kx.VERSIONS[FOOTER] = CASES
    provenance = {'builds': {}}
    samples = root / 'record-samples.csv'
    rows = []
    for build in ('baseline', 'candidate'):
        folder = root / build
        run = folder / 'run'
        meta = json.loads((run / 'metadata.json').read_text())
        hashes = json.loads((folder / 'fixture.json').read_text())
        for name in ('record-vectors.inc', 'record.o', PRC):
            if sha256(folder / name) != hashes[name]:
                raise ValueError(f'changed benchmark input: {name}')
        if (meta['dragonball_overclock'] != 1 or meta['prc_sha256'] != hashes[PRC]
                or sha256(run / PRC) != hashes[PRC]
                or meta['session_sha256'] != sha256(run / 'session.img')):
            raise ValueError('wrong emulator settings, app or session')
        # The PRC header carries build timestamps. Also identify its exact code.
        code = folder / 'key-exchange-code0001.bin'
        if not code.stat().st_size or code.read_bytes() not in (run / PRC).read_bytes():
            raise ValueError('linked code missing from installed app')
        hashes[code.name] = sha256(code)
        shared = {name: meta[name] for name in
                  ('dragonball_overclock', 'emulator_sha256', 'session_sha256')}
        for name in ('record-vectors.inc', 'record.o'):
            shared[name] = hashes.pop(name)
        if provenance.setdefault('inputs', shared) != shared:
            raise ValueError('inputs differ across builds')
        text = kx.extract(run / 'databases.zip')
        if text != (run / 'results.csv').read_text():
            raise ValueError('results do not match the exported database')
        hashes['results.csv'] = sha256(run / 'results.csv')
        provenance['builds'][build] = hashes
        values = kx.load(text)
        for case in CASES:
            ticks = []
            for sample in range(SAMPLES):
                elapsed, hz = values[case, sample]
                if hz != 100:
                    raise ValueError('expected the m515 clock')
                rows.append((build, case, sample, BATCH, 1024, elapsed, hz))
                ticks.append(elapsed)
            print(f'{build} {case}: {median(ticks)} ticks, '
                  f'{BATCH * hz / median(ticks):.2f} KiB/s')
    with samples.open('w', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(('build', 'case', 'sample', 'records', 'bytes_per_record', 'ticks', 'frequency_hz'))
        writer.writerows(rows)
    provenance['samples_sha256'] = sha256(samples)
    (root / 'record-provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'run':
        sys.path.insert(0, str(BENCH))
        import key_exchange_results
        key_exchange_results.VERSIONS[FOOTER] = CASES
        sys.argv[1] = '--key-exchange'
        runpy.run_path(str(BENCH / 'run-emulator.py'), run_name='__main__')
        return
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    builder = commands.add_parser('build')
    builder.add_argument('archive', type=Path, help='production libwolfssl-tls13.a')
    builder.add_argument('output', type=Path, help='isolated benchmark build directory')
    commands.add_parser('collect').add_argument('root', type=Path)
    commands.add_parser('run', help='use run-emulator.py options with --dragonball-overclock 1')
    args = parser.parse_args()
    if args.command == 'collect':
        collect(args.root)
    else:
        build(args.archive.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
