# TX IMAP Trace

This Palm OS 5 test app investigates the TLS 1.3 freeze reported in
[issue #2](https://github.com/palmsnipe/palm-tls/issues/2). It uses the
installed Palm TLS library and a 32 KiB application stack. It opens a fresh
TCP connection to `imap.gmail.com:993` and attempts a cooperative TLS 1.3
handshake. It closes the session without logging in, reading mail or sending
any IMAP commands.

**Diagnostic only.** To match the report, the probe uses `palmTlsVerifyNone`.
A successful handshake here does not authenticate the server. Keep CA and
hostname verification enabled in mail applications.

## Run

1. From the repository root, run `make -C library/tests/tx-imap test`.
   Install `build/TxImapTrace.prc` from this directory alongside the existing
   Full ARM library. There is no need to downgrade the library.
2. Open **TX IMAP Trace**. No connection starts until you tap **1 tick**
   or **15 ticks**. Try **1 tick** first. Both the initial open and each
   subsequent handshake call use that timeout.
3. If the app stops responding, photograph the screen if possible. The
   stage identifies the call about to execute. Include the device model,
   Palm OS version, installed PRC and whether the step counter kept moving.
   Avoid repeated runs if the device resets.

The screen shows the timeout, number of `SessionHandshake` calls started,
elapsed ticks in `SessionOpen`, the longest completed follow-up call, error
fields from the last return, and the installed library version. On the test
TX there are 100 ticks per second. Zero steps means that the initial open
did all the work. Status 13 (`WouldBlock`) can have TLS 2 and Net 4626 while
waiting for data. Status 14 means cancellation succeeded.

**Stop** and the 20-second or 512-step limits take effect between calls.
They cannot interrupt a call still in progress. The probe saves the stage
in unsaved app preferences on transitions and every 16 retries. **Last**
on relaunch identifies the previous checkpoint. A reset can lose it.

## Emulator observations

The published Full ARM PRCs were installed individually in fresh Cloudpilot
Palm TX session copies (`cp-uarm --net-native --mips 100`). Each row below
shows one live test per button with a launcher exit and relaunch between
tests. All six completed without a freeze or reset. Values are Palm ticks,
not wall-clock measurements of Gmail latency.

| Version | 1 tick, open | 1 tick, follow-up | 15 ticks, open | 15 ticks, follow-ups |
| --- | ---: | ---: | ---: | ---: |
| 0.1.12 | 19 | 12 (one call) | 26 | 0 |
| 0.1.17 | 8 | 8 (one call) | 14 | 0 |
| 0.1.19 | 8 | 8 (one call) | 15 | 0 |

A separate diagnostic ran three successive one-tick handshakes per version.
All nine returned `WouldBlock` before completing through `SessionHandshake`.
Separate root-verified controls also passed on 0.1.17 and 0.1.19. Sampling
the 68K stack pointer during a cold open in an instrumented emulator showed
at least 26,100 bytes remaining on each version. This measurement covers
the test app's 68K stack only. The native ARM stack, the reporter's app
and the physical TX Wi-Fi driver were outside the test.

## Slow network control

A separate loopback test used a local TLS 1.3 server with the benchmark
P-256 certificate, a 100 Hz guest clock and host timestamps for call
boundaries. With a 15-tick timeout and a one-second pause, 0.1.17 returned
`WouldBlock` and needed five subsequent calls. Sending the same 803-byte
server reply in 40 pieces about 75 ms apart instead kept the whole
handshake inside `SessionOpen` for 3.12 seconds on 0.1.17 and 3.14 seconds
on 0.1.19. At one tick, 0.1.19 returned control 156 times and still
completed. A loopback build with a silent server also confirmed that
**Stop** cancelled a pending handshake and closed the socket.

[ContinueHandshake and the NetLib callbacks](../../src/tls_engine.c)
in the tested releases allowed multiple reads per call, each with the full
timeout. This explains a temporary stall when bytes arrive slowly. It does
not establish the cause of the reported hardware freeze or reset.

## Cooperative budget retest

With the cumulative budget and the same 40-piece loopback test at 15 ticks,
the initial call returned in 49 ms and the longest call took 135 ms. The
app regained control 38 times before the handshake completed. The total
still reflected the server's three-second delay. A one-tick run completed
after 189 returns. The clock limits further network waits and cannot
preempt a running driver or cryptographic operation.

Live IMAP completed with 1 and 15 ticks. A separate one-tick check with
GTS Root R1 and hostname verification also passed.

After the five certificate changes, the 15-tick loopback run returned
from open in 69 ms, yielded 36 times and completed in 3.18 seconds. The
longest call was 13 Palm ticks, or 165 ms between host trace events. The
two clocks can diverge under emulation. The one-tick run yielded 157 times.
Full and Modern also received Gmail's IMAP greeting on port 993 with only
GTS Root R1 and hostname verification, over both TLS 1.2 and TLS 1.3.
These are emulator observations. A persistent freeze on hardware remains
unconfirmed.
