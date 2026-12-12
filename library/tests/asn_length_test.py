"""Compare the ARM engine's ASN.1 template length path with wolfSSL."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
source = (root / '.palm-tls/src/wolfssl/wolfcrypt/src/asn.c').read_text()
start = source.index('int GetLength_ex(const byte* input,')
decoder = source[start:source.index('\n}', start) + 2]
start = source.index('/* Get the encoded length. */', source.index('int GetASN_Items('))
template = source[start:source.index('/* Store length of data. */', start)]
assert 'PALM_WOLFSSL_PARSED_CA_CACHE' in template

with tempfile.TemporaryDirectory() as directory:
    unit = Path(directory) / 'length.c'
    unit.write_text('''
#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t byte;
typedef uint32_t word32;
enum { ASN_LONG_LENGTH = 128, ASN_INDEF_LENGTH = 128,
       BUFFER_E = -132, ASN_PARSE_E = -140 };
#define WOLFSSL_MSG(msg) ((void)0)
#define PALM_WOLFSSL_PARSED_CA_CACHE
''' + decoder + '''
static int calls;
#define GetASN_Length(...) (++calls, GetLength_ex(__VA_ARGS__))
static int parse(const byte* input, word32 idx, word32 end, word32* next)
{
    int len;
    int depth = 1;
    word32 endIdx[] = { 512, end };
''' + template + '''
    *next = idx;
    return len;
}

static void check(const byte* input, word32 idx, word32 end)
{
    word32 next = idx, reference = idx;
    int len;
    int result = GetLength_ex(input, &reference, &len, end, 1);
    calls = 0;
    assert(parse(input, idx, end, &next) == (result < 0 ? ASN_PARSE_E : result));
    assert(next == reference);
    assert(calls == (idx >= end || input[idx] >= ASN_LONG_LENGTH));
}

int main(void)
{
    byte data[512] = {0};
    /* The enclosing sequence may end well before the actual buffer. */
    for (unsigned i = 0; i < 256; ++i) {
        data[7] = (byte)i;
        for (unsigned end = 6; end <= 136; ++end)
            check(data, 7, end);
    }
    /* Shortest valid encodings at the two long-form boundaries. */
    data[7] = 0x81;
    data[8] = 128;
    check(data, 7, 136);
    check(data, 7, 137);
    data[7] = 0x82;
    data[8] = 1;
    check(data, 7, 265);
    check(data, 7, 266);
    /* A missing length must not dereference the buffer. */
    check(NULL, 0, 0);
    check(NULL, UINT32_MAX, UINT32_MAX);
    return 0;
}
''')
    binary = unit.with_suffix('')
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', str(unit), '-o', str(binary)
    ], check=True)
    subprocess.run([str(binary)], check=True)
print('ASN.1 template length bounds and long-form fallback passed')
