#!/usr/bin/env python3
"""Exercise the P-256 validation, agreement and verification bridges with the native kernel."""
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

from crypto_oracle_test import G, N, P, multiply

root = Path(__file__).resolve().parents[1]
source = (root / 'src/tls_armlet.c').read_text()
bridge = source[source.index('/* Exact domain checks'):source.index('int PalmTlsArmletP256Multiply(')]
agree_bridge = source[source.index('int PalmTlsArmletP256Agree('):source.index('static Boolean IsP256Order')]
generator = source[source.index('static const UInt8 kP256Generator'):source.index('static Boolean RunP256KnownAnswer')]
verify_bridge = source[source.index('int PalmTlsArmletVerifyP256Hash'):source.index('int PalmTlsArmletP256OrderReduce')]
errors = (root.parent / '.palm-tls/src/wolfssl/wolfssl/wolfcrypt/error-crypt.h').read_text()
defines = '\n'.join('#define ' + name + ' ' + re.search(r'\b' + name + r'\s*=\s*(-?\d+)', errors).group(1)
                    for name in ('IS_POINT_E', 'ECC_OUT_OF_RANGE_E', 'ECC_BAD_ARG_E'))


def array(name, number):
    return 'static const UInt16 ' + name + '[16] = {' + ','.join(str((number >> (16*i)) & 65535) for i in range(16)) + '};\n'


def shared_x(name, scalar):
    x = multiply(scalar, (qx, qy))[0].to_bytes(32, 'big')
    return 'static const UInt8 ' + name + '[32] = {' + ','.join(map(str, x)) + '};\n'


# The same affine key and nonce sign three different hash lengths.
qx, qy = multiply(7, G)
sig_r = multiply(11, G)[0] % N
digest = bytes(range(1, 65))
signatures = [
    ((int.from_bytes(digest[:min(n, 32)], 'big') + sig_r * 7) * pow(11, -1, N)) % N
    for n in (20, 32, 64)
]

with tempfile.TemporaryDirectory() as directory:
    build = Path(directory)
    unit = build / 'test.c'
    unit.write_text('''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "armlet_abi.h"
typedef uint8_t UInt8;
typedef uint16_t UInt16;
typedef int16_t Int16;
typedef uint32_t UInt32;
typedef int Boolean;
typedef struct { int used, sign; UInt16 dp[264]; } fp_int;
typedef fp_int mp_int;
typedef struct { fp_int *x, *y, *z; } ecc_point;
typedef struct {
    UInt8 version, leftUsed, rightUsed, command;
    UInt8 left[528], right[528], output[528];
} PalmTlsArmletMultiplyRequest;
#define FP_ZPOS 0
#define FP_NEG 1
#define FP_EQ 0
#define MP_OKAY 0
#define false 0
#define true 1
#define MemSet(p,n,v) memset(p,v,n)
#define MemMove memmove
#define PalmTlsVerifyProfileEnter(phase) ((void)0)
#define PalmTlsVerifyProfileLeave() ((void)0)
static Boolean gArmletEnabled = true;
static void *gArmletEntryP = (void *)1;
static PalmTlsArmletMultiplyRequest storage;
static PalmTlsArmletMultiplyRequest *gRequestP = &storage;
static ecc_point *gRawP256PointP;
static UInt32 forcedStatus;
static int failCommand, invalidResponse, mockAffine;
static int calls;
extern UInt32 PalmTlsArmletEntry(const void *, void *, void *);
static UInt32 PceNativeCall(void *entry, void *request) {
    assert(entry); calls++;
    PalmTlsArmletMultiplyRequest *params = request;
    if (params->command == PALM_TLS_ARMLET_COMMAND_P256_MUL) {
        assert(params->version == PALM_TLS_ARMLET_VERSION);
        assert(params->leftUsed == 1 && params->rightUsed == 0);
        if (mockAffine) {
            memset(params->output, 0, 64);
            params->output[63] = (UInt8)(mockAffine - 1);
            return PALM_TLS_ARMLET_P256_SUCCESS;
        }
    }
    if (failCommand && params->command == failCommand) return PALM_TLS_ARMLET_ERROR;
    if (invalidResponse && params->command == PALM_TLS_ARMLET_COMMAND_P256_VERIFY) {
        params->output[0] = 2; return PALM_TLS_ARMLET_SUCCESS;
    }
    return forcedStatus ? forcedStatus : PalmTlsArmletEntry(0,request,0);
}
static int fp_cmp_d(fp_int *a, UInt16 b) {
    if (a->sign == FP_NEG || !a->used) return -1;
    if (a->used > 1) return 1;
    return a->dp[0] == b ? FP_EQ : a->dp[0] < b ? -1 : 1;
}
''' + defines + '\n' + bridge + agree_bridge + generator + verify_bridge + '\n' +
        array('qx', qx) + array('qy', qy) + array('sigR', sig_r) +
        array('privateKey', N-42) + shared_x('fullX', N-42) + shared_x('paddedX', 119) +
        ''.join(array('sigS' + str(i), sig) for i, sig in enumerate(signatures)) +
        array('gx', G[0]) + array('gy', G[1]) + array('prime', P) + array('order', N) +
        array('af', P-3) + array('bf', (G[1]**2-G[0]**3+3*G[0]) % P) + '''
static void load(fp_int *value, const UInt16 *digits) {
    memset(value,0,sizeof(*value)); value->used=16;
    memcpy(value->dp,digits,32);
}
static void checkAgreement(fp_int *scalar, ecc_point *peer, int dispatched, const UInt8 *want) {
    _Alignas(4) UInt8 output[36];
    UInt8 expected[sizeof(output)];
    int before = calls;
    gRawP256PointP = peer;
    memset(&storage, 0xa5, sizeof(storage));
    memset(output, 0x5a, sizeof(output));
    memcpy(expected, output, sizeof(output));
    if (want) memcpy(expected + 1, want, 32);
    assert(PalmTlsArmletP256Agree(scalar, peer, output + 1) == (want != NULL));
    assert(!memcmp(output, expected, sizeof(output)));
    assert(calls == before + dispatched);
    if (dispatched) {
        assert(storage.command == PALM_TLS_ARMLET_COMMAND_P256_MUL);
        assert(!gRawP256PointP);
        assert(!memcmp(storage.left, (UInt8[32]){0}, 32));
        assert(!memcmp(storage.output, (UInt8[64]){0}, 64));
    } else {
        /* Reject bad peers before copying a private scalar into shared storage. */
        for (int i = 0; i < 32; i++) assert(storage.left[i] == 0xa5);
    }
}
static void testAgreement(void) {
    fp_int k, x, y, z = {1, FP_ZPOS, {1}};
    ecc_point peer = {&x, &y, &z};
    load(&x, qx); load(&y, qy); load(&k, privateKey);
    checkAgreement(&k, &peer, 1, fullX);
    /* 119 * (7G) has a 31-byte X. ECDH must still export 32 bytes. */
    k.used = 1; k.dp[0] = 119;
    assert(!paddedX[0] && paddedX[1]);
    checkAgreement(&k, &peer, 1, paddedX);
    k.used = 0;
    checkAgreement(&k, &peer, 1, NULL);
    load(&k, order);
    checkAgreement(&k, &peer, 1, NULL);
    load(&k, privateKey);
    forcedStatus = PALM_TLS_ARMLET_ERROR;
    checkAgreement(&k, &peer, 1, NULL);
    forcedStatus = 0;
    /* An all-zero affine pair is infinity. A zero X alone is permissible. */
    mockAffine = 1;
    checkAgreement(&k, &peer, 1, NULL);
    mockAffine = 2;
    checkAgreement(&k, &peer, 1, (UInt8[32]){0});
    mockAffine = 0;

    fp_int *values[] = {&k, &x, &y, &z};
    for (int i = 0; i < 4; i++) {
        fp_int *v = values[i];
        int used = v->used;
        v->sign = FP_NEG;
        checkAgreement(&k, &peer, 0, NULL);
        v->sign = FP_ZPOS; v->used = 17; v->dp[16] = 1;
        checkAgreement(&k, &peer, 0, NULL);
        if (v != &z) {
            v->used = -1;
            checkAgreement(&k, &peer, 0, NULL);
        }
        v->used = used;
    }
    z.dp[0] = 2;
    checkAgreement(&k, &peer, 0, NULL);
    z.used = 0;
    checkAgreement(&k, &peer, 0, NULL);
    z.used = 1; z.dp[0] = 1;
    load(&x, prime);
    checkAgreement(&k, &peer, 0, NULL);
    load(&x, qx); load(&y, prime);
    checkAgreement(&k, &peer, 0, NULL);
    load(&y, qy);
    gArmletEnabled = false;
    checkAgreement(&k, &peer, 0, NULL);
    gArmletEnabled = true; gArmletEntryP = NULL;
    checkAgreement(&k, &peer, 0, NULL);
    gArmletEntryP = (void *)1; gRequestP = NULL;
    checkAgreement(&k, &peer, 0, NULL);
    gRequestP = &storage;
    checkAgreement(NULL, &peer, 0, NULL);
    checkAgreement(&k, NULL, 0, NULL);
    checkAgreement(&k, &(ecc_point){NULL, &y, &z}, 0, NULL);
    checkAgreement(&k, &(ecc_point){&x, NULL, &z}, 0, NULL);
    checkAgreement(&k, &(ecc_point){&x, &y, NULL}, 0, NULL);
    int before = calls;
    assert(!PalmTlsArmletP256Agree(&k, &peer, NULL) && calls == before);
    gRawP256PointP = NULL;
}
int main(void) {
    fp_int x,y,z,a,b,p;
    ecc_point point={&x,&y,&z};
    int result=123, before, i;
    load(&x,gx); load(&y,gy); memset(&z,0,sizeof(z)); z.used=1;z.dp[0]=1;
    load(&a,af);load(&b,bf);load(&p,prime);
    memset(&storage,0xa5,sizeof(storage));
    assert(PalmTlsArmletP256Validate(&point,&result) && result==MP_OKAY && calls==1);
    for(i=0;i<528;i++) assert(storage.output[i]==0xa5);
    y.dp[0]^=1;
    assert(PalmTlsArmletP256Validate(&point,&result) && result==IS_POINT_E);
    load(&y,gy);before=calls;
    /* Bounds precede affine/curve checks, including negative zero and 257 bits. */
    x.sign=FP_NEG;z.dp[0]=2;
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_OUT_OF_RANGE_E);
    x.used=0;
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_OUT_OF_RANGE_E);
    load(&x,prime);
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_OUT_OF_RANGE_E);
    x.used=17;x.dp[16]=1;
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_OUT_OF_RANGE_E);
    load(&x,gx);load(&y,prime);
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_OUT_OF_RANGE_E);
    load(&y,gy);y.sign=FP_NEG;
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_OUT_OF_RANGE_E);
    load(&y,gy);
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_BAD_ARG_E);
    z.dp[0]=1;z.sign=FP_NEG;
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_BAD_ARG_E);
    z.sign=FP_ZPOS;z.used=0;
    assert(PalmTlsArmletP256Validate(&point,&result) && result==ECC_BAD_ARG_E);
    assert(calls==before);z.used=1;
    /* The equation-only hook deliberately ignores Z, matching _ecc_is_point. */
    z.dp[0]=2;
    assert(PalmTlsArmletP256IsPoint(&point,&a,&b,&p,&result) && result==MP_OKAY);
    z.dp[0]=1;before=calls;result=123;
    a.dp[0]^=1;
    assert(!PalmTlsArmletP256IsPoint(&point,&a,&b,&p,&result));load(&a,af);
    b.dp[0]^=1;
    assert(!PalmTlsArmletP256IsPoint(&point,&a,&b,&p,&result));load(&b,bf);
    p.dp[0]^=1;
    assert(!PalmTlsArmletP256IsPoint(&point,&a,&b,&p,&result));load(&p,prime);
    x.sign=FP_NEG;
    assert(!PalmTlsArmletP256IsPoint(&point,&a,&b,&p,&result));load(&x,gx);
    assert(result==123 && calls==before);
    /* Disabled/missing engines and unknown native statuses always fall back. */
    gArmletEnabled=false;
    assert(!PalmTlsArmletP256Validate(&point,&result));
    assert(!PalmTlsArmletP256IsPoint(&point,&a,&b,&p,&result));
    gArmletEnabled=true;gArmletEntryP=0;
    assert(!PalmTlsArmletP256Validate(&point,&result));gArmletEntryP=(void *)1;
    gRequestP=0;
    assert(!PalmTlsArmletP256Validate(&point,&result));gRequestP=&storage;
    assert(!PalmTlsArmletP256Validate(0,&result));
    assert(!PalmTlsArmletP256Validate(&point,0));
    assert(result==123 && calls==before);
    forcedStatus=PALM_TLS_ARMLET_ERROR;
    assert(!PalmTlsArmletP256Validate(&point,&result) && result==123);
    forcedStatus=PALM_TLS_ARMLET_P256_OUT_OF_RANGE;
    assert(!PalmTlsArmletP256IsPoint(&point,&a,&b,&p,&result) && result==123);
    forcedStatus=0;
    fp_int r,s;
    UInt8 hash[64];
    for (i=0;i<64;i++) hash[i]=(UInt8)(i+1);
    load(&x,qx); load(&y,qy); load(&r,sigR);
    const UInt16 *signatures[] = {sigS0,sigS1,sigS2};
    unsigned lengths[] = {20,32,64};
    for (i=0;i<3;i++) {
        load(&s,signatures[i]);
        assert(PalmTlsArmletVerifyP256Hash(hash,lengths[i],&r,&s,&point,&result) && result==1);
        hash[0]^=1;
        assert(PalmTlsArmletVerifyP256Hash(hash,lengths[i],&r,&s,&point,&result) && result==0);
        hash[0]^=1;
    }
    result=123;
    for (i=0;i<2;i++) {
        failCommand=i ? PALM_TLS_ARMLET_COMMAND_P256_VERIFY : PALM_TLS_ARMLET_COMMAND_P256_ORDER;
        assert(!PalmTlsArmletVerifyP256Hash(hash,32,&r,&s,&point,&result) && result==123);
    }
    failCommand=0; invalidResponse=1;
    assert(!PalmTlsArmletVerifyP256Hash(hash,32,&r,&s,&point,&result) && result==123);
    invalidResponse=0;
    memset(&s,0,sizeof(s));
    assert(!PalmTlsArmletVerifyP256Hash(hash,32,&r,&s,&point,&result) && result==123);
    load(&s,order);
    assert(!PalmTlsArmletVerifyP256Hash(hash,32,&r,&s,&point,&result) && result==123);
    load(&s,sigS1); load(&r,order);
    assert(!PalmTlsArmletVerifyP256Hash(hash,32,&r,&s,&point,&result) && result==123);
    r.used=-1;
    assert(!PalmTlsArmletVerifyP256Hash(hash,32,&r,&s,&point,&result) && result==123);
    load(&r,sigR); y.dp[0]^=1;
    assert(!PalmTlsArmletVerifyP256Hash(hash,32,&r,&s,&point,&result) && result==123);
    testAgreement();
    return 0;
}
''')
    binary = build / 'test'
    subprocess.run(shlex.split(os.environ.get('CC','cc')) + [
        '-std=c17','-O2','-Wall','-Wextra','-Werror','-DPALM_ARMLET_HOST_TEST',
        '-I'+str(root/'arm'),'-I'+str(root/'build/generated'),
        str(unit),str(root/'arm/multiply.c'),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True)
print('P-256 validation, agreement, verification, cleanup and fallback checks passed')
