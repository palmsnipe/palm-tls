// SPDX-License-Identifier: GPL-3.0-or-later
import { writeFileSync } from 'node:fs';

// Edwards25519 affine base point and parameter from RFC 7748 §4.1.
const prime = (1n << 255n) - 19n;
const d = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const base = [
    15112221349535400772501151409588531511454012693041857206046113283949847762202n,
    46316835694926478169428394003475163141307993866256225615783033603165251855960n,
];
// Prime order of the Edwards base point (RFC 8032 §5.1).
const order = (1n << 252n) + 27742317777372353535851937790883648493n;
const groups = 3;
const width = Number(process.argv[3] ?? 5);
if (!Number.isInteger(width) || width < 2 || width > 7) throw new Error('invalid comb width');
const rows = Math.ceil(255 / (groups * width));
const bits = rows * groups * width;
// For an N-bit comb, k + bias is even and below 2^(N+1). Reading the N
// bits of (k + bias)/2 as coefficients +1 or -1 reconstructs k - order.
const bias = (1n << BigInt(bits)) - 1n - order;
const bytes = Array.from({ length: Math.ceil((bits + 1) / 8) }, (_, i) =>
    '0x' + ((bias >> BigInt(8 * i)) & 0xffn).toString(16).padStart(2, '0'));
const mod = value => ((value % prime) + prime) % prime;

function inverse(value) {
    let result = 1n;
    for (let exponent = prime - 2n; exponent; exponent >>= 1n) {
        if (exponent & 1n) result = mod(result * value);
        value = mod(value * value);
    }
    return result;
}

function add([x1, y1], [x2, y2]) {
    const product = mod(d * x1 * x2 * y1 * y2);
    return [
        mod((x1 * y2 + x2 * y1) * inverse(1n + product)),
        mod((y1 * y2 + x1 * x2) * inverse(1n - product)),
    ];
}

if (mod((1n + base[1]) * inverse(1n - base[1])) !== 9n)
    throw new Error('Edwards base point does not map to the X25519 base point');

const teeth = [base];
for (let tooth = 1; tooth < groups * width; tooth++) {
    let point = teeth[tooth - 1];
    for (let row = 0; row < rows; row++) point = add(point, point);
    teeth.push(point);
}

function limbs(value) {
    const words = Array.from({ length: 16 }, (_, i) =>
        '0x' + ((value >> BigInt(16 * i)) & 0xffffn).toString(16).padStart(4, '0'));
    return '{{' + words.join(', ') + '}}';
}

// Store only the entries whose last tooth has positive sign. Complementing
// all bits negates a point, so the other half needs no storage.
const tables = [];
for (let group = 0; group < groups; group++) {
    const entries = [];
    for (let digit = 0; digit < (1 << (width - 1)); digit++) {
        let point = teeth[group * width + width - 1];
        for (let i = 0; i < width - 1; i++) {
            const [x, y] = teeth[group * width + i];
            point = add(point, [digit & (1 << i) ? x : mod(-x), y]);
        }
        const [x, y] = point;
        entries.push([mod(y + x), mod(y - x), mod(2n * d * x * y)].map(limbs).join(',\n            '));
    }
    tables.push(entries.join('\n        },\n        {\n            '));
}
writeFileSync(process.argv[2], `/* Generated signed Edwards25519 fixed-base comb. */
enum { COMB_WIDTH = ${width}, COMB_ROWS = ${rows}, COMB_GROUPS = ${groups},
       COMB_ENTRIES = 1 << (COMB_WIDTH - 1) };
static const uint8_t kCombBias[] = { ${bytes.join(', ')} };
static const AffineNiels kComb[COMB_GROUPS][COMB_ENTRIES] = {
    {
        {
            ${tables.join('\n        }\n    },\n    {\n        {\n            ')}
        }
    },
};
`);
