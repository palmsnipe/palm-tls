#!/usr/bin/env python3
"""Build or run just the two native X25519 cases from the Tkxb benchmark."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

BENCH = Path(__file__).resolve().parents[2]
FOOTER = '# complete x25519-native-v1'


def build(palm, out):
    out.mkdir(parents=True, exist_ok=True)
    app = (BENCH / 'key-exchange.c').read_text()
    # Keep the original known-answer cases, input checks and Palm database.
    app = app[:app.index('static Boolean P256(')] + app[app.index('static Boolean X25519Native('):]
    start = app.index('        Boolean ok = sample & 1 ?')
    end = app.index('\n', app.index('        if (!ok) return false;', start))
    app = app[:start] + '        if (!X25519Native(db, sample)) return false;' + app[end:]
    app = app.replace('# complete key-exchange-v3', FOOTER)
    if FOOTER not in app:
        raise ValueError('unexpected completion marker')
    (out / 'direct.c').write_text(app)
    rules = out / 'direct.mk'
    rules.write_text('$(BUILD)/direct.o: $(BUILD)/direct.c $(BUILD)/key_exchange_vectors.inc FORCE\n'
                     '\t$(CC) $(KX_FLAGS) -c $< -o $@\n'
                     '$(BUILD)/key-exchange.elf $(BUILD)/key-exchange-code0001.bin '
                     '$(BUILD)/PalmTLSKeyExchangeBench.prc: FORCE\n')
    names = ('tls_x25519_68k.o', 'palm_comba_68k.o')
    for name in names:
        shutil.copyfile(palm / name, out / name)
    objects = ' '.join(str(out / x) for x in ('direct.o', *names, 'startup.o'))
    subprocess.run(['make', '-C', str(BENCH), '-f', 'Makefile', '-f', str(rules),
                    f'BUILD={out}', f'KX_OBJECTS={objects}', 'key-exchange'], check=True)
    hashes = {name: sha256((out / name).read_bytes()).hexdigest() for name in
              (*names, 'key_exchange_vectors.inc', 'direct.o', 'key-exchange-code0001.bin',
               'PalmTLSKeyExchangeBench.prc')}
    (out / 'fixture.json').write_text(json.dumps(hashes, indent=2) + '\n')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'run':
        sys.path.insert(0, str(BENCH))
        import key_exchange_results
        key_exchange_results.VERSIONS[FOOTER] = ('x25519_fixed_keygen', 'x25519_native_agreement')
        sys.argv[1] = '--key-exchange'
        runpy.run_path(str(BENCH / 'run-emulator.py'), run_name='__main__')
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('command', choices=['build'])
        parser.add_argument('palm', type=Path, help='frozen production objects directory')
        parser.add_argument('output', type=Path, help='isolated benchmark build directory')
        args = parser.parse_args()
        build(args.palm.resolve(), args.output.resolve())
