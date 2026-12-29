#!/usr/bin/env python3
"""Check OS 5 resource discovery across cold starts, retries and protocol switches."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / 'src/palm_library.c').read_text()
start = source.index('static Boolean SupportsProtocol(')
end = source.index('#ifndef PALM_TLS_INSECURE_TEST_RANDOM', start)
code = '''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
typedef bool Boolean;
typedef uint16_t UInt16;
typedef uint32_t UInt32;
#define PALM_TLS_ARM_RESIDENT
enum { palmTlsProtocolTls11 = 1, palmTlsProtocolTls12, palmTlsProtocolTls13,
       palmTlsProtocolModern };
enum { PALM_TLS_CAP_TLS_1_1 = 1, PALM_TLS_CAP_TLS_1_2 = 2,
       PALM_TLS_CAP_TLS_1_3 = 4, PALM_TLS_CAP_MODERN = 8 };
typedef struct {
    struct { Boolean loaded; UInt16 protocol; } engine;
    UInt32 installedProtocols;
} PalmTlsLibraryState;
static UInt32 installed, scans;
static UInt32 InstalledProtocolCapabilities(void) { scans++; return installed; }
''' + source[start:end] + '''
int main(void)
{
    PalmTlsLibraryState state = {0}, reopened = {0};
    assert(!ResidentProtocolAvailable(&state, palmTlsProtocolTls13));
    installed = PALM_TLS_CAP_TLS_1_3 | PALM_TLS_CAP_TLS_1_2;
    for (int i = 0; i < 5; i++) {
        assert(ResidentProtocolAvailable(&state, palmTlsProtocolTls13));
        assert(ResidentProtocolAvailable(&state, palmTlsProtocolTls12));
    }
    assert(scans == 2);
    assert(!ResidentProtocolAvailable(&state, palmTlsProtocolModern));
    installed |= PALM_TLS_CAP_MODERN;
    assert(ResidentProtocolAvailable(&state, palmTlsProtocolModern));
    assert(scans == 4);
    installed = 0;
    assert(!ResidentProtocolAvailable(&reopened, palmTlsProtocolTls13));
    reopened.engine.loaded = true;
    reopened.engine.protocol = palmTlsProtocolTls13;
    assert(ResidentProtocolAvailable(&reopened, palmTlsProtocolTls13));
    assert(scans == 5);
    assert(!ProtocolAvailable(0xffff));
}
'''
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'test'
    subprocess.run(shlex.split(os.getenv('CC', 'cc')) +
                   ['-std=c17', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-', '-o', exe],
                   input=code, text=True, check=True)
    subprocess.run([exe], check=True)
print('OS 5 positive protocol lookups survive engine purge and expire on last close')
