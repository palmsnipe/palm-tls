#!/usr/bin/env python3
"""Exercise the production ARM handshake callbacks with scripted NetLib reads."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / 'src/tls_engine.c').read_text()
callbacks = source[source.index('static int TlsReceive('):source.index('static int TlsSend(')]
chunk = next(line for line in source.splitlines() if line.startswith('#define PALM_TLS_IO_CHUNK '))
test = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define WOLFSSL_NO_TLS12
#define PALM_WOLFSSL_ENABLE_ARMLET_MATH
typedef int16_t Int16;
typedef uint16_t UInt16;
typedef bool Boolean;
enum { errNone, netErrTimeout, netErrWouldBlock, netErrSocketBusy,
       netErrAlreadyInProgress, netErrCmdNotDone, netErrSocketClosedByRemote,
       netErrSocketInputShutdown, netErrOther };
enum { WOLFSSL_CBIO_ERR_GENERAL = -1, WOLFSSL_CBIO_ERR_WANT_READ = -2,
       WOLFSSL_CBIO_ERR_CONN_CLOSE = -3 };

typedef struct WOLFSSL WOLFSSL;
struct WOLFSSL {
    int (*recv)(WOLFSSL *, char *, int, void *);
    void *read;
};
typedef struct {
    WOLFSSL *sessionP;
    int netRefNum, socket, timeoutTicks, lastError;
    bool cooperative, opening;
} PalmTlsEngineControl;

#define wolfSSL_GetIOReadCtx(s) ((s)->read)
#define wolfSSL_SetIOReadCtx(s, p) ((s)->read = (p))
#define wolfSSL_SSLSetIORecv(s, cb) ((s)->recv = (cb))
#define MemMove memmove
static int calls, depth, resets, allocated, fail, timeout, error, available, offset;
static char wire[4096];
#define PalmTlsHandshakeProfileEnter(p) (++depth)
#define PalmTlsHandshakeProfileLeave() (--depth)
#define EvtResetAutoOffTimer() (++resets)
static void *WolfPalmMalloc(size_t size) {
    if (fail) return NULL;
    ++allocated;
    return malloc(size);
}
static void MemPtrFree(void *p) {
    assert(p && allocated > 0);
    --allocated;
    free(p);
}
static int PalmTlsReceive(int net, int socket, char *p, int n, int ticks, int *err) {
    assert(net == 3 && socket == 4 && ticks == timeout && depth == 1);
    assert(n > 0 && n <= 2048);
    ++calls;
    *err = error;
    if (error) return -1;
    if (n > available) n = available;
    memcpy(p, wire + offset, n);
    offset += n;
    available -= n;
    return n;
}
''' + chunk + '\n' + callbacks + r'''
static void take(WOLFSSL *s, int len, int result, int expected) {
    char buffer[4096];
    memset(buffer, '!', sizeof(buffer));
    int n = s->recv(s, buffer, len, s->read);
    assert(n == result && depth == 0);
    if (n > 0) assert(memcmp(buffer, wire + expected, n) == 0);
    assert(buffer[n > 0 ? n : 0] == '!');
}
int main(void) {
    for (int i = 0; i < 4096; ++i) wire[i] = (char)(i * 13);
    WOLFSSL ssl;
    PalmTlsEngineControl slot = {&ssl, 3, 4, 0, errNone, true, true};
    ssl.read = &slot;
    ssl.recv = TlsReceive;
    StartFlight(&slot);
    available = 25;
    take(&ssl, 5, 5, 0);
    take(&ssl, 9, 9, 5);
    assert(calls == 1 && resets == 0);
    FinishFlight(&slot, false);
    slot.opening = false;
    take(&ssl, 5, 5, 14);
    take(&ssl, 9, 6, 19);
    assert(calls == 1 && ssl.read == &slot && ssl.recv == TlsReceive && !allocated);
    available = 60;
    take(&ssl, 3, 3, 25);
    assert(calls == 2 && available == 57);

    slot.opening = true;
    StartFlight(&slot);
    available = 2;
    take(&ssl, 5, 2, 28);
    for (error = netErrTimeout; error <= netErrCmdNotDone; ++error) {
        take(&ssl, 3, WOLFSSL_CBIO_ERR_WANT_READ, 0);
        assert(slot.lastError == error);
    }
    slot.cooperative = false;
    slot.timeoutTicks = timeout = 99;
    error = errNone;
    available = 3;
    take(&ssl, 3, 3, 30);
    assert(slot.lastError == errNone && resets == 1);
    available = 2500;
    take(&ssl, 3000, 2048, 33);
    take(&ssl, 452, 452, 2081);
    FinishFlight(&slot, false);
    assert(ssl.read == &slot && !allocated);

    StartFlight(&slot);
    available = 0;
    take(&ssl, 5, WOLFSSL_CBIO_ERR_CONN_CLOSE, 0);
    error = netErrSocketClosedByRemote;
    take(&ssl, 5, WOLFSSL_CBIO_ERR_CONN_CLOSE, 0);
    error = netErrOther;
    take(&ssl, 5, WOLFSSL_CBIO_ERR_GENERAL, 0);
    error = errNone;
    available = 80;
    take(&ssl, 5, 5, 2533);
    FinishFlight(&slot, true);
    assert(!allocated && ssl.read == &slot);
    fail = 1;
    StartFlight(&slot);
    available = 12;
    take(&ssl, 5, 5, 2613);
    assert(!allocated && available == 7);
    FinishFlight(&slot, true);
    return 0;
}
'''
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory)
    unit, binary = path / 'test.c', path / 'test'
    unit.write_text(test)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=c17', '-Wall', '-Wextra', '-Werror', str(unit), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print('ARM handshake receive buffering, partial reads, timeouts and cleanup passed')
