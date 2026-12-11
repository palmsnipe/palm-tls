#!/usr/bin/env python3
"""Time public point operations from frozen production objects in the Tkxb app."""
import argparse
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
sys.path.insert(0, str(BENCH.parent / 'tests'))
from crypto_oracle_test import P, G, add, multiply

COUNT = 256
SAMPLES = 5
FOOTER = '# complete p256-points-v1'


def encode(*coordinates):
    fields = []
    for c in coordinates:
        value = (c << 256) % P
        limbs = ','.join(f'0x{value >> (16*i) & 65535:04x}' for i in range(16))
        fields.append('{{' + limbs + '}}')
    return '{' + ','.join(fields) + '}'


def chain(point, z, doubling):
    # Advance the affine reference point and track the expected Z separately.
    for _ in range(COUNT):
        x, y = point
        z = (y * z**4 if doubling else (G[0] - x) * z**3) % P
        point = add(point, point if doubling else G)
    return encode(point[0] * z**2, point[1] * z**3, z)


def vectors():
    table = f'enum {{ COUNT = {COUNT}, SAMPLES = {SAMPLES} }};\n'
    table += f'static const Affine256 generator = {encode(*G)};\n'
    seeds = [(multiply(i, G), i) for i in range(2, SAMPLES + 2)]
    for name, steps in [('initial', None), ('doubled', True), ('added', False)]:
        table += f'static const Point256 {name}[SAMPLES] = {{\n'
        for point, z in seeds:
            row = (encode(point[0] * z**2, point[1] * z**3, z) if steps is None
                   else chain(point, z, steps))
            table += row + ',\n'
        table += '};\n'
    return table


def build(field, output):
    output.mkdir(parents=True, exist_ok=True)
    (output / 'points.inc').write_text(vectors())
    app = (BENCH / 'key-exchange.c').read_text()
    # Reuse the Palm database writer, status marker and event loop.
    source = '#include <PalmOS.h>\n#include <wolfssl/wolfcrypt/ecc.h>\n'
    source += app[app.index('#define RESULT_NAME'):app.index('typedef struct')]
    source += app[app.index('static void Show('):app.index('static Boolean P256(')]
    source += (HERE / 'point-chain.c').read_text() + '\n'
    source += app[app.index('UInt32 PilotMain('):].replace('# complete key-exchange-v3', FOOTER)
    if FOOTER not in source:
        raise ValueError('Tkxb completion marker changed')
    (output / 'points.c').write_text(source)
    shutil.copyfile(field / 'palm_comba_68k.o', output / 'comba.o')
    extension = output / 'points.mk'
    extension.write_text('$(BUILD)/points.o: $(BUILD)/points.c $(BUILD)/points.inc FORCE\n'
                         '\t$(CC) $(KX_FLAGS) -c $< -o $@\n'
                         '$(BUILD)/field.o: $(FIELD)/tls_p256_68k.o FORCE\n'
                         '\t$(PREFIX)/bin/m68k-none-elf-objcopy --globalize-symbol=PointDoublePublic '
                         '--globalize-symbol=PointMixedSumPublic $< $@\n')
    objects = ' '.join(str(output / name) for name in ('points.o', 'field.o', 'comba.o', 'startup.o'))
    subprocess.run(['make', '-C', str(BENCH), '-f', 'Makefile', '-f', str(extension),
                    f'BUILD={output}', f'FIELD={field}', f'KX_OBJECTS={objects}', 'key-exchange'], check=True)


if __name__ == '__main__':
    if sys.argv[1:2] == ['run']:
        sys.path.insert(0, str(BENCH))
        import key_exchange_results
        key_exchange_results.VERSIONS[FOOTER] = ('p256_double', 'p256_add')
        sys.argv[1] = '--key-exchange'
        runpy.run_path(str(BENCH / 'run-emulator.py'), run_name='__main__')
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('command', choices=['build'])
        parser.add_argument('field', type=Path)
        parser.add_argument('output', type=Path)
        args = parser.parse_args()
        build(args.field.resolve(), args.output.resolve())
