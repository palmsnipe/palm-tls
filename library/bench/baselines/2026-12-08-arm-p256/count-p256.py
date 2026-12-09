#!/usr/bin/env python3
"""Compare checked P-256 ARMlet requests on the Unicorn PXA255 and PXA270 models."""
import argparse
import csv
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests'))
from crypto_oracle_test import (
    Arm, G, LEFT, N, OUTPUT, P, RIGHT, SUCCESS, add, field_request, field_traces,
    integer, multiply, point, request, secret_scalar_traces,
)

# The common hooks count ARM-state instructions or monitor SP and stack memory.
spec = importlib.util.spec_from_file_location('meter', HERE.parent / '2026-12-03-arm-aes-cache/count-records.py')
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)

R = 1 << 256
R_INVERSE = pow(R, -1, P)


def operands(command, left=b'', right=b'', mapped=False):
    data = request(command)
    data[1] = mapped
    data[LEFT:LEFT + len(left)] = left
    data[RIGHT:RIGHT + len(right)] = right
    return data


def cases():
    # Use the same scalar, peer (d*G), residues and double-scalar inputs as bench.c.
    d = int('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721', 16)
    b = int('eeabcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567', 16)
    for op, name in enumerate(('multiply', 'square', 'reduce')):
        for count in (1, 128):
            value = d
            for _ in range(count):
                wide = (value * b, value * value, b * R + value)[op]
                value = wide * R_INVERSE % P
            yield 'field_' + name, field_request(op, d, b, count), integer(value)

    public = multiply(d, G)
    for name, base in (('fixed', G), ('general', public)):
        expected = point(multiply(d, base))
        for mapped in (False, True):
            data = operands(1, integer(d), point(base), mapped)
            yield name + ('_affine' if mapped else '_raw'), data, expected

    # Supply a nontrivial Montgomery/Jacobian representation of the public key.
    z = b
    coords = (public[0] * z**2, public[1] * z**3, z)
    jacobian = b''.join(integer(v * R % P) for v in coords)
    yield 'map', operands(5, right=jacobian), point(public)
    yield 'validate', operands(8, right=point(public)), b''

    a = N - 2
    three, five = multiply(3, G), multiply(5, G)
    for suffix, p1, p2 in (('', three, five), ('_generator', G, five), ('_generator_right', three, G)):
        expected = add(multiply(a, p1), multiply(b, p2))
        scalars, points = integer(a) + integer(b), point(p1) + point(p2)
        yield 'mul2add' + suffix, operands(4, scalars, points), point(expected)
        yield 'verify' + suffix, operands(13, scalars + integer(expected[0] % N), points), b'\x01'

    # Check a valid signature and its altered digest independently of the ARM
    # order command. The verify measurements include the point operation only.
    digest, nonce = N - 2, b
    r = multiply(nonce, G)[0] % N
    s = (digest + d * r) * pow(nonce, -1, N) % N
    inverse = pow(s, -1, N)
    for changed in (False, True):
        e = digest ^ changed
        u1, u2 = e * inverse % N, r * inverse % N
        scalars = integer(u1) + integer(u2)
        if not changed:
            order = operands(6, integer(e) + integer(r) + integer(s))
            yield 'order', order, scalars + integer(inverse)
        result = add(multiply(u1, G), multiply(u2, public))
        valid = result[0] % N == r
        if valid == changed:
            raise ValueError('invalid ECDSA fixture')
        verify = operands(13, scalars + integer(r), point(G) + point(public))
        yield 'ecdsa_invalid' if changed else 'ecdsa_valid', verify, bytes([valid])


def affine(raw):
    # Check the raw multiplication result without calling the image's mapper.
    x, y, z = (int.from_bytes(raw[i:i + 32], 'big') for i in (0, 32, 64))
    if max(x, y, z) >= P or z == 0:
        raise ValueError('noncanonical or infinite Jacobian output')
    inv_z = pow(z * R_INVERSE % P, -1, P)
    return point((x * R_INVERSE * inv_z**2 % P, y * R_INVERSE * inv_z**3 % P))


def measure(probe, skew, name, template, expected):
    data = template.copy()
    data[OUTPUT:] = b'\xa5' * (len(data) - OUTPUT)
    probe.instructions = probe.touched = probe.reserved = 0
    status = probe.arm.invoke(data, skew)
    raw = name.endswith('_raw')
    end = OUTPUT + (96 if raw else len(expected))
    result = data[OUTPUT:end]
    if (status != SUCCESS or data[:OUTPUT] != template[:OUTPUT] or
            data[end:] != b'\xa5' * (len(data) - end) or
            (affine(result) if raw else result) != expected):
        raise ValueError(f'{name} failed at request offset {skew}')
    metrics = (probe.touched, probe.reserved) if probe.stack else (probe.instructions,)
    if min(metrics) <= 0:
        raise ValueError('empty native trace')
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--stack', action='store_true', help='measure stack depth with aligned requests')
    modes.add_argument('--traces', action='store_true', help='run the field and secret-scalar trace tests')
    args = parser.parse_args()
    cpus = ('pxa255', 'pxa270')
    if args.traces:
        if not __debug__:
            parser.error('the trace tests require Python assertions')
        for cpu in cpus:
            for image in (args.baseline, args.candidate):
                arm = Arm(image, cpu)
                field_traces(arm)
                secret_scalar_traces(arm)
                print(f'{cpu} {image.name} passed field and private-scalar traces')
        return

    writer = csv.writer(sys.stdout, lineterminator='\n')
    metrics = ('touched_bytes', 'reserved_bytes') if args.stack else ('instructions',)
    writer.writerow(('cpu', 'case', 'command', 'iterations', 'request_offset',
                     *(f'{image}_{m}' for image in ('baseline', 'candidate') for m in metrics)))
    vectors = list(cases())
    for cpu in cpus:
        baseline = meter.Probe(args.baseline, cpu, args.stack)
        candidate = meter.Probe(args.candidate, cpu, args.stack)
        for skew in range(1 if args.stack else 4):
            for name, data, expected in vectors:
                case = skew, name, data, expected
                writer.writerow((cpu, name, data[3], data[2] if data[3] == 7 else 1, skew,
                                 *measure(baseline, *case), *measure(candidate, *case)))


if __name__ == '__main__':
    main()
