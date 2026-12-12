#!/usr/bin/env python3
"""Time short native calls with the paired Palm app from the Poly1305 study."""
import argparse
import hmac
import importlib.util
import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('paired', HERE.parent / '2026-12-11-arm-poly1305/paired.py')
paired = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paired)


def vectors():
    tests = HERE.parents[2] / 'tests'
    key, nonce, aad, plain = bytes(range(32)), bytes(range(12)), bytes(range(5)), bytes(range(37))
    state = b'expand 32-byte k' + key + bytes(4) + nonce
    values = dict(kState=b''.join(state[i:i + 4][::-1] for i in range(0, 64, 4)),
                  kKey=key, kNonce=nonce, kAad=aad, kPlain=plain,
                  kHmac=hmac.digest(key, plain[:32], 'sha256'))
    for name, length in (('aes', 16), ('chacha', 32)):
        data = dict(key=key[:length].hex(), nonce=nonce.hex(), aad=aad.hex(), plaintext=plain.hex())
        result, = json.loads(subprocess.check_output(['node', tests / f'{name}_oracle.mjs'],
                                                    input=json.dumps([data]).encode()))
        values[name + 'Tag'] = bytes.fromhex(result['tag'])
        values[name + 'Cipher'] = bytes.fromhex(result['ciphertext'])
    return ''.join(f'static const unsigned char {name}[] = {{' + ','.join(map(str, data)) + '};\n'
                   for name, data in values.items())


# Reuse the two-image resource builder, alternation, timer and backup checks.
# Put the request and record in separate parts of the aligned heap buffer.
paired.vectors = vectors
paired.OPERATIONS = ('chacha_37', 'gcm_uncached_37', 'hmac_sha256_32')
paired.ITERATIONS = (8192, 4096, 4096)
paired.LENGTHS = (37, 37, 32)
paired.BATCH = paired.BATCH.split('static int Batch(')[0] + r'''
static int Batch(BenchContext *context, UInt16 op, UInt16 count, UInt32 *elapsed)
{
    UInt8 *r = context->record + (-(UInt32)context->record & 3U);
    UInt8 *left = r + PALM_TLS_ARMLET_LEFT_OFFSET;
    UInt8 *src = r + 2048, *dst = src + 64, *aad = dst + 64;
    UInt8 *key = left + 4;
    UInt8 *tag = left + (op == 0 ? PALM_TLS_ARMLET_CHACHA_TAG_OFFSET :
                                   PALM_TLS_ARMLET_GCM_RECORD_TAG);
    UInt8 *addresses = left + (op == 0 ? PALM_TLS_ARMLET_CHACHA_INPUT_OFFSET :
                                         PALM_TLS_ARMLET_GCM_RECORD_INPUT);
    const UInt8 *restore = op == 0 ? kState : kKey;
    UInt16 restoreSize = op == 0 ? 64 : 16;
    NativeFuncType *entry = (NativeFuncType *)context->entry;
    MemSet(r, sizeof(context->request), 0);
    r[0] = PALM_TLS_ARMLET_VERSION;
    if (op == 2) {
        r[3] = PALM_TLS_ARMLET_COMMAND_HMAC_SHA256;
        r[1] = r[2] = 32;
        MemMove(left, kKey, 32);
        MemMove(r + PALM_TLS_ARMLET_RIGHT_OFFSET, kPlain, 32);
    } else {
        if (op == 0) {
            r[3] = PALM_TLS_ARMLET_COMMAND_CHACHA_POLY;
        } else {
            /* Command 17 is the fallback without a persistent key cache. */
            r[3] = PALM_TLS_ARMLET_COMMAND_AES_GCM_RECORD;
            r[1] = r[2] = 16;
            MemMove(left + PALM_TLS_ARMLET_GCM_RECORD_NONCE, kNonce, 12);
        }
        MemMove(src, kPlain, 37);
        MemMove(aad, kAad, 5);
        MemSet(dst, 37, 0xa5);
        PutBig32(addresses, (UInt32)src);
        PutBig32(addresses + 4, (UInt32)dst);
        PutBig32(addresses + 8, 37);
        PutBig32(addresses + 12, (UInt32)aad);
        PutBig32(addresses + 16, 5);
    }
    UInt32 start = context->clock();
    for (UInt16 j = 0; j < count; j++) {
        if (op != 2) MemMove(key, restore, restoreSize);
        if (PceNativeCall(entry, r) != PALM_TLS_ARMLET_SUCCESS) return 0;
    }
    *elapsed = context->clock() - start;
    if (op == 2)
        return MemCmp(r + PALM_TLS_ARMLET_OUTPUT_OFFSET, kHmac, 32) == 0 &&
               MemCmp(left, kKey, 32) == 0 &&
               MemCmp(r + PALM_TLS_ARMLET_RIGHT_OFFSET, kPlain, 32) == 0;
    for (UInt16 i = 0; i < (op == 0 ? 64 : 32); i++) if (key[i]) return 0;
    if (op == 1)
        for (UInt16 i = 0; i < 64 + 752; i++)
            if (r[PALM_TLS_ARMLET_RIGHT_OFFSET + i]) return 0;
    return MemCmp(src, kPlain, 37) == 0 && MemCmp(aad, kAad, 5) == 0 &&
           MemCmp(dst, op == 0 ? chachaCipher : aesCipher, 37) == 0 &&
           MemCmp(tag, op == 0 ? chachaTag : aesTag, 16) == 0;
}
'''
start = paired.PAIRS.index('        const char *name')
end = paired.PAIRS.index('        Show(name);')
paired.PAIRS = paired.PAIRS[:start] + '''
        const char *name = op == 0 ? "chacha_37" : (op == 1 ? "gcm_uncached_37" : "hmac_sha256_32");
        UInt16 count = op == 0 ? 8192 : 4096;
        UInt16 length = op == 2 ? 32 : 37;
''' + paired.PAIRS[end:]


if __name__ == '__main__':
    os.umask(0o077)
    if not __debug__:
        raise SystemExit('Keep assertions enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--mode', choices=('prepare', 'run', 'check', 'all'), default='all')
    args = parser.parse_args()
    paired.execute(args.work.resolve(), args.before, args.after, args.mode)
