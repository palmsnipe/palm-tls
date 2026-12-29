#!/usr/bin/env python3
"""Exercise cooperative budgets, retries and ARM handshake buffering."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / 'src/tls_engine.c').read_text()
start = source.index('static Int32 NetworkWait(')
callbacks = source[start:source.index('#ifdef PALM_WOLFSSL_PARSED_CA_CACHE', start)]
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
typedef int32_t Int32;
typedef uint32_t UInt32;
typedef uint16_t UInt16;
typedef bool Boolean;
enum { errNone, netErrTimeout, netErrWouldBlock, netErrSocketBusy,
       netErrAlreadyInProgress, netErrCmdNotDone, netErrSocketClosedByRemote,
       netErrSocketInputShutdown, netErrOther };
enum { WOLFSSL_CBIO_ERR_GENERAL = -1, WOLFSSL_CBIO_ERR_WANT_READ = -2,
       WOLFSSL_CBIO_ERR_CONN_CLOSE = -3, WOLFSSL_CBIO_ERR_WANT_WRITE = -4 };

typedef struct WOLFSSL WOLFSSL;
struct WOLFSSL {
    int (*recv)(WOLFSSL *, char *, int, void *);
    void *read;
};
typedef struct {
    WOLFSSL *sessionP;
    int netRefNum, socket, timeoutTicks, lastError;
    bool cooperative, opening;
    UInt32 stepStartTicks;
    bool stepRead, stepWrote;
} PalmTlsEngineControl;
static UInt32 now;
static UInt32 TimGetTicks(void) { return now; }

#define wolfSSL_GetIOReadCtx(s) ((s)->read)
#define wolfSSL_SetIOReadCtx(s, p) ((s)->read = (p))
#define wolfSSL_SSLSetIORecv(s, cb) ((s)->recv = (cb))
static int moves;
#define MemMove(d,s,n) (++moves, memmove(d,s,n))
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
static int PalmTlsSend(int net, int socket, const char *p, int n, int ticks, int *err) {
    assert(net == 3 && socket == 4 && ticks == timeout && depth == 1 && p);
    ++calls;
    *err = error;
    return error ? -1 : n;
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
static void budget(void) {
    WOLFSSL ssl;
    PalmTlsEngineControl a = {&ssl, 3, 4, 10, 0, true, true, UINT32_MAX - 3, false, false};
    PalmTlsEngineControl b = a;
    char data[8];
    ssl.read = &a;
    ssl.recv = TlsReceive;
    StartFlight(&a);
    /* Rollover, partial server flight and elapsed setup time. */
    now = 0;
    timeout = 6;
    assert(TlsSend(&ssl, data, 1, &a) == 1);
    now = 3;
    timeout = 3;
    available = 8;
    take(&ssl, 5, 5, 0);
    timeout = 0;
    assert(TlsSend(&ssl, data, 1, &a) == 1);
    /* A different session has independent read/write allowances. */
    timeout = 3;
    assert(TlsSend(&ssl, data, 1, &b) == 1);
    timeout = 0;
    take(&ssl, 3, 3, 5);
    available = 5;
    take(&ssl, 2, 2, 8);
    assert(calls == 5);
    now = 6;
    /* Buffered bytes remain consumable, but no further NetLib call. */
    take(&ssl, 3, 3, 10);
    take(&ssl, 1, WOLFSSL_CBIO_ERR_WANT_READ, 0);
    assert(a.lastError == netErrTimeout);
    assert(TlsSend(&ssl, data, 1, &a) == WOLFSSL_CBIO_ERR_WANT_WRITE);
    assert(a.lastError == netErrTimeout && calls == 5 && depth == 0);
    a.stepStartTicks = now;
    a.stepRead = a.stepWrote = false;
    timeout = 10;
    available = 1;
    take(&ssl, 1, 1, 13);
    error = netErrWouldBlock;
    assert(TlsSend(&ssl, data, 1, &a) == WOLFSSL_CBIO_ERR_WANT_WRITE);
    error = netErrOther;
    timeout = 0;
    assert(TlsSend(&ssl, data, 1, &a) == WOLFSSL_CBIO_ERR_GENERAL);
    FinishFlight(&a, true);
    now += 100;
    a.opening = false;
    timeout = 10;
    error = 0;
    assert(TlsSend(&ssl, data, 1, &a) == 1);
    assert(!depth && !allocated && !resets);
    now = offset = calls = 0;
}
int main(void) {
    for (int i = 0; i < 4096; ++i) wire[i] = (char)(i * 13);
    budget();
    WOLFSSL ssl;
    PalmTlsEngineControl slot = {&ssl, 3, 4, 1, errNone, true, true, 0, false, false};
    timeout = 1;
    ssl.read = &slot;
    ssl.recv = TlsReceive;
    StartFlight(&slot);
    moves = 0;
    available = 25;
    take(&ssl, 5, 5, 0);
    take(&ssl, 9, 9, 5);
    assert(calls == 1 && resets == 0 && moves == 1);
    FinishFlight(&slot, false);
    slot.opening = false;
    take(&ssl, 5, 5, 14);
    take(&ssl, 9, 6, 19);
    assert(moves == 2); /* Neither complete header needed a trap. */
    assert(calls == 1 && ssl.read == &slot && ssl.recv == TlsReceive && !allocated);
    available = 60;
    take(&ssl, 3, 3, 25);
    assert(calls == 2 && available == 57);

    slot.opening = true;
    timeout = 0;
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
print('Handshake budgets, clock rollover, slot isolation, buffering and cleanup passed')
