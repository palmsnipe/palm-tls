#!/usr/bin/env python3
"""Build or run the standalone P-256 square benchmark with production Palm objects."""
import argparse
import hashlib
import json
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1]
ITERATIONS = 4096
SAMPLES = 5
CASE = 'p256_square_4096'
FOOTER = '# complete p256-square-4096-v1'
PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1
RADIX = 2**256


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def vectors():
    seeds, expected = [], []
    for i in range(SAMPLES):
        tag = f'PalmTLS P-256 public square chain {i}'.encode('ascii')
        seed = int.from_bytes(hashlib.sha256(tag).digest(), 'big') % PRIME
        seeds.append(seed * RADIX % PRIME)
        expected.append(pow(seed, 1 << ITERATIONS, PRIME) * RADIX % PRIME)
    return seeds, expected


def build(field, output):
    output.mkdir(parents=True, exist_ok=True)
    seeds, expected = vectors()
    table = f'enum {{ SQUARE_SAMPLES = {SAMPLES}, SQUARE_ITERATIONS = {ITERATIONS} }};\n'
    for name, numbers in [('seeds', seeds), ('expected', expected)]:
        table += f'static const Fe256 {name}[SQUARE_SAMPLES] = {{\n'
        for value in numbers:
            table += '    {{' + ', '.join(f'0x{(value >> (16*i)) & 65535:04x}' for i in range(16)) + '}},\n'
        table += '};\n'
    (output / 'square-vectors.inc').write_text(table)

    # Reuse Tkxb's exact Palm database, display marker, and application startup.
    app = (BENCH / 'key-exchange.c').read_text()
    interface = app[app.index('static void Show('):app.index('static Boolean P256(')]
    pilot = app[app.index('UInt32 PilotMain('):].replace('# complete key-exchange-v3', FOOTER)
    if FOOTER not in pilot:
        raise ValueError('Tkxb completion marker changed')
    definitions = app[app.index('#define RESULT_NAME'):app.index('typedef struct')]
    source = '#include <PalmOS.h>\n#include <wolfssl/wolfcrypt/ecc.h>\n' + definitions
    source += interface + (HERE / 'square-chain.c').read_text() + '\n' + pilot
    (output / 'square.c').write_text(source)

    extension = output / 'square.mk'
    extension.write_text('$(BUILD)/square.o: $(BUILD)/square.c $(BUILD)/square-vectors.inc FORCE\n'
                         '\t$(CC) $(KX_FLAGS) -c $< -o $@\n'
                         '$(BUILD)/field.o: $(FIELD)/tls_p256_68k.o FORCE\n'
                         '\t$(PREFIX)/bin/m68k-none-elf-objcopy --globalize-symbol=FeSquarePublic $< $@\n'
                         '$(BUILD)/key-exchange.elf $(BUILD)/key-exchange-code0001.bin '
                         '$(BUILD)/PalmTLSKeyExchangeBench.prc: FORCE\n')
    # The original target has a FORCE rule for the normal library objects.
    # Use isolated copies so the benchmark can never rebuild its inputs.
    shutil.copyfile(field / 'palm_comba_68k.o', output / 'comba.o')
    objects = ' '.join(str(output / name) for name in ('square.o', 'field.o', 'comba.o', 'startup.o'))
    subprocess.run(['make', '-C', str(BENCH), '-f', 'Makefile', '-f', str(extension),
                    f'BUILD={output}', f'FIELD={field}', f'KX_OBJECTS={objects}', 'key-exchange'], check=True)
    inputs = {name: sha256(field / name) for name in ('tls_p256_68k.o', 'palm_comba_68k.o')}
    artifacts = {name: sha256(output / name) for name in
                 ('square.o', 'field.o', 'key-exchange.elf', 'key-exchange-code0001.bin', 'PalmTLSKeyExchangeBench.prc')}
    details = dict(samples=SAMPLES, iterations=ITERATIONS, production_objects=inputs, artifacts=artifacts,
                   seeds_montgomery=[f'{v:064x}' for v in seeds],
                   expected_montgomery=[f'{v:064x}' for v in expected])
    (output / 'fixture.json').write_text(json.dumps(details, indent=2) + '\n')


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'run':
        sys.path.insert(0, str(BENCH))
        import key_exchange_results
        key_exchange_results.VERSIONS[FOOTER] = (CASE,)
        sys.argv[1] = '--key-exchange'
        runpy.run_path(str(BENCH / 'run-emulator.py'), run_name='__main__')
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['build'])
    parser.add_argument('field', type=Path, help='production palm build directory')
    parser.add_argument('output', type=Path, help='isolated benchmark build directory')
    args = parser.parse_args()
    build(args.field.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
