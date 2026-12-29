#!/usr/bin/env python3
"""Exercise Palm TLS clock sampling, UTC conversion and ARM trust scope."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / 'src/tls_palm.c').read_text()
adapter = source[source.index('#define PALM_UNIX_EPOCH_OFFSET'):
                 source.index('void *WolfPalmMalloc(')]
test = r'''
#include <assert.h>
#include <stdint.h>
#include <time.h>
typedef int16_t Int16;
typedef int32_t Int32;
typedef uint32_t UInt32;
typedef struct { Int16 second, minute, hour, day, month, year, weekDay; } DateTimeType;
typedef struct { time_t now, converted; struct tm date; } PalmTlsTrustClock;
enum { prefTimeZone, prefDaylightSavingAdjustment };
static int samples, preferences, queries, conversions;
static UInt32 seconds, rom = 5;
static Int16 zone, dst;
#define FtrGet(a,b,c) (++queries, *(c) = rom)
#define sysMakeROMVersion(a,b,c,d,e) (a)
#define TimGetSeconds() (++samples, seconds)
static Int16 PrefGetPreference(int p) { ++preferences; return p == prefTimeZone ? zone : dst; }
static void TimSecondsToDateTime(UInt32 sec, DateTimeType *out) {
    ++conversions;
    *out = (DateTimeType){sec % 60, 0, 0, 9, 2, 2026, 1};
}
''' + adapter + r'''
int main(void) {
    time_t t;
    struct tm date;
    seconds = PALM_UNIX_EPOCH_OFFSET + 90000;
    zone = -300;
    dst = 60;
    assert(WolfPalmTime(&t) == 104400 && t == 104400);
    assert(WolfPalmGmtime(&t, &date) && date.tm_year == 126 && date.tm_mon == 1);
    date.tm_mon = 7;
    assert(WolfPalmGmtime(&t, &date) && date.tm_mon == 1);
#ifdef PALM_WOLFSSL_PARSED_CA_CACHE
    PalmTlsTrustClock scope;
    assert(conversions == 1 && queries == 0);
    WolfPalmTrustClockBegin(&scope);
    assert(WolfPalmTrustDate()->tm_mon == 1 && conversions == 1);
    ++seconds;
    assert(WolfPalmTime(NULL) == 104400 && samples == 2);
    WolfPalmTrustClockEnd();
    assert(!WolfPalmTrustDate());
    assert(WolfPalmTime(&t) == 104401 && WolfPalmGmtime(&t, &date));
    assert(conversions == 2 && date.tm_sec == 1);
    --seconds;
    assert(WolfPalmTime(&t) == 104400 && WolfPalmGmtime(&t, &date));
    assert(conversions == 3 && date.tm_sec == 0);
    dst = 0;
    assert(WolfPalmTime(&t) == 108000 && WolfPalmGmtime(&t, &date));
    assert(conversions == 4 && samples == 5 && preferences == 10 && !queries);
    (void)rom;
#else
    assert(conversions == 2 && queries == 1 && preferences == 2);
    rom = 3;
    assert(WolfPalmTime(NULL) == 90000 && queries == 2 && preferences == 2);
#endif
    t = -1;
    assert(!WolfPalmGmtime(&t, &date));
    return 0;
}
'''
with tempfile.TemporaryDirectory() as tmp:
    unit = Path(tmp) / 'clock.c'
    exe = Path(tmp) / 'clock'
    unit.write_text(test)
    for flags in ([], ['-DPALM_WOLFSSL_PARSED_CA_CACHE']):
        subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
            '-std=c17', '-Wall', '-Wextra', '-Werror', *flags, str(unit),
            '-o', str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
print('Palm UTC conversion, trust clock lifetime and preference sampling passed')
