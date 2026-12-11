"""Exercise wolfSSL's trusted-peer probe and the following leaf parse."""
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

vendor = Path(__file__).resolve().parents[2] / '.palm-tls/src/wolfssl'
source = (vendor / 'src/internal.c').read_text()
header = (vendor / 'wolfssl/internal.h').read_text()
buckets = re.search(r'#define TP_TABLE_SIZE\s+(\d+)', header).group(1)
start = source.rindex('\n#if ', 0, source.index('#define PALM_CHECK_PEER_TABLE'))
helper = source[start:source.index('int ProcessPeerCerts(', start)]
start = source.index('/* check for trusted peer and get untrustedDepth', start)
lookup = source[start:source.index("/* check certificate up to peer's first", start)]
start = source.index('if (args->count > 0)', source.index('case TLS_ASYNC_DO:', start))
leaf = source[start:source.index(';', source.index('ret = ProcessPeerCertParse(', start)) + 1]

with tempfile.TemporaryDirectory() as directory:
    unit = Path(directory) / 'test.c'
    unit.write_text(f'#define TP_TABLE_SIZE {buckets}\n' + '''
#include <assert.h>
#include <string.h>
typedef int TrustedPeerCert;
typedef struct {
    TrustedPeerCert* tpTable[TP_TABLE_SIZE];
#ifndef NO_WOLFSSL_CM_VERIFY
    void* verifyCallback;
#endif
} WOLFSSL_CERT_MANAGER;
typedef struct {
    WOLFSSL_CERT_MANAGER* cm;
    struct { int verifyPeer, verifyNone; } options;
    void* verifyCallback;
} WOLFSSL;
#define SSL_CM(ssl) ((ssl)->cm)
''' + helper + '''
#if defined(PALM_CHECK_PEER_TABLE) != EXPECT_SKIP
#error Unexpected profile for the trusted-peer optimization
#endif
typedef struct { int selfSigned; } Cert;
typedef struct {
    int count, certIdx, haveTrustPeer, dCertInit, untrustedDepth;
    Cert* dCert;
} Args;
enum { NO_VERIFY, VERIFY };
static char trace[32];
static int parseError, verifyError;
static int parse(Args* args, int mode) {
    static Cert cert;
    if (args->haveTrustPeer) return 0;
    args->dCert = &cert;
    args->dCertInit = 1;
    strcat(trace, mode == VERIFY ? "V" : "N");
    return mode == VERIFY ? verifyError : parseError;
}
#define ProcessPeerCertParse(ssl, args, type, mode, hash, signer) parse(args, mode)
#define FreeDecodedCert(cert) strcat(trace, "F")
#define WOLFSSL_MSG(msg) ((void)0)
#ifdef WOLFSSL_TRUST_PEER_CERT
static TrustedPeerCert* match;
#define GetTrustedPeer(cm, cert) (strcat(trace, "L"), match)
#endif
static int process(WOLFSSL* ssl, Args* args) {
    int ret = 0;
#ifdef OPENSSL_EXTRA
    int alreadySigner = 0;
#endif
    if (!args->count) goto exit_ppc;
    ''' + lookup + '''
    /* Omit intermediate processing, then run the actual TLS_ASYNC_DO call. */
    ''' + leaf + '''
    }
exit_ppc:
    return ret;
}
static void check(WOLFSSL* ssl, int count, int idx, const char* expected, int result) {
    Args args = {.count = count, .certIdx = idx};
    trace[0] = 0;
    assert(process(ssl, &args) == result);
    assert(strcmp(trace, expected) == 0);
}
int main(void) {
    WOLFSSL_CERT_MANAGER cm = {0};
    WOLFSSL ssl = {.cm = &cm, .options.verifyPeer = 1};
    /* N = preliminary parse, L = lookup, F = discard, V = verified parse. */
#ifdef WOLFSSL_TRUST_PEER_CERT
    const char* normal = EXPECT_SKIP ? "V" : "NLFV";
    check(&ssl, 1, 0, normal, 0);
    verifyError = -41;
    check(&ssl, 1, 0, normal, -41);
    verifyError = 0;
    TrustedPeerCert entry = 1;
    for (int i = 0; i < TP_TABLE_SIZE; ++i) {
        cm.tpTable[i] = &entry;
        check(&ssl, 1, 0, "NLFV", 0);
        match = &entry;
        check(&ssl, 1, 0, "NL", 0);
        match = cm.tpTable[i] = NULL;
    }
    ssl.cm = NULL;
    check(&ssl, 1, 0, "NLFV", 0);
    ssl.cm = &cm;
    ssl.verifyCallback = &cm;
    check(&ssl, 1, 0, "NLFV", 0);
    parseError = -42;
    check(&ssl, 1, 0, "N", -42);
    parseError = 0;
    ssl.verifyCallback = NULL;
#ifndef NO_WOLFSSL_CM_VERIFY
    cm.verifyCallback = &cm;
    check(&ssl, 1, 0, "NLFV", 0);
    cm.verifyCallback = NULL;
#endif
    ssl.options.verifyPeer = 0;
    check(&ssl, 1, 0, "NLFV", 0);
    ssl.options.verifyPeer = 1;
    ssl.options.verifyNone = 1;
    check(&ssl, 1, 0, "NLFN", 0);
    ssl.options.verifyNone = 0;
    check(&ssl, 2, 0, "NLFV", 0);
    check(&ssl, 2, 1, "V", 0);
    check(&ssl, 1, 0, normal, 0);
#else
    check(&ssl, 1, 0, "V", 0);
#endif
    return 0;
}
''')
    executable = unit.with_suffix('')
    compiler = shlex.split(os.environ.get('CC', 'cc'))
    for flag in ('', '-DNO_WOLFSSL_CM_VERIFY', '-UPALM_WOLFSSL_ARMLET_MATH',
                 '-USINGLE_THREADED', '-UWOLFSSL_TRUST_PEER_CERT', '-DOPENSSL_EXTRA',
                 '-DWOLFSSL_ASYNC_CRYPT', '-DWOLFSSL_NONBLOCK_OCSP'):
        skip = int(flag in ('', '-DNO_WOLFSSL_CM_VERIFY'))
        subprocess.run(compiler + [
            '-std=c17', '-Wall', '-Wextra', '-Werror', '-DPALM_WOLFSSL_ARMLET_MATH',
            '-DSINGLE_THREADED', '-DWOLFSSL_TRUST_PEER_CERT', f'-DEXPECT_SKIP={skip}',
            *([flag] if flag else []), str(unit), '-o', str(executable)
        ], check=True)
        subprocess.run([executable], check=True)
    print(f'Peer lookup guards, all {buckets} trusted-peer buckets and verified leaf parse passed')
