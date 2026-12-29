/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Issue #2. Deliberately test the unverified handshake only. Never exchange
 * application data or accept a user-supplied destination. */
#include <PalmOS.h>
#include <NetMgr.h>
#define PALMOS 1
#include "../../include/palm_tls.h"

#define HOST "imap.gmail.com"
#define CREATOR 'PtI3'

typedef struct {
    Char stage[28];
    Char version[9];
    UInt16 ticks, steps;
    UInt32 openTicks, maxStep;
    Err err;
    UInt16 status, net, platform;
    Int16 tls;
} Trace;

/* Read the installed library's version, independent of the app's resources. */
static void GetVersion(Trace *t)
{
    LocalID id = DmFindDatabase(0, PALM_TLS_LIB_NAME);
    if (!id) return;
    DmOpenRef db = DmOpenDatabase(0, id, dmModeReadOnly);
    if (!db) return;
    UInt16 index = DmFindResource(db, 'tver', 1, NULL);
    if (index != dmMaxRecordIndex) {
        MemHandle h = DmGetResourceIndex(db, index);
        if (h) {
            UInt32 length = MemHandleSize(h);
            if (length > 0 && length <= sizeof(t->version)) {
                const Char *p = MemHandleLock(h);
                if (p) {
                    MemMove(t->version, p, length);
                    t->version[sizeof(t->version)-1] = 0;
                    MemHandleUnlock(h);
                }
            }
            DmReleaseResource(h);
        }
    }
    DmCloseDatabase(db);
}

static void Line(Coord y, const Char *text)
{
    WinDrawChars(text, StrLen(text), 5, y);
}

static void Draw(const Trace *t, Boolean previous)
{
    RectangleType box = {{0, 55}, {160, 83}};
    Char line[72];
    WinEraseRectangle(&box, 0);
    WinDrawLine(5, 56, 154, 56);
    if (!t->ticks) {
        Line(65, "Choose a timeout to start.");
        Line(82, "Try 1 tick first. If it stalls,");
        Line(95, "note the last step shown.");
        return;
    }
    StrPrintF(line, "%s%s", previous ? "Last  " : "", t->stage);
    Line(60, line);
    StrPrintF(line, "Timeout %u    Steps %u", t->ticks, t->steps);
    Line(73, line);
    StrPrintF(line, "Open %lu   Max step %lu ticks", t->openTicks, t->maxStep);
    Line(86, line);
    StrPrintF(line, "Err %d    Status %u", (Int16)t->err, t->status);
    Line(99, line);
    StrPrintF(line, "TLS %d    Net %u", t->tls, t->net);
    Line(112, line);
    StrPrintF(line, "Platform %u", t->platform);
    Line(125, line);
    WinDrawChars(t->version, StrLen(t->version), 113, 125);
}

static void Mark(Trace *t, const Char *stage)
{
    Boolean changed = StrCompare(t->stage, stage) != 0;
    StrCopy(t->stage, stage);
    Draw(t, false);
    /* Keep every step visible, but limit writes during repeated timeouts. */
    if (changed || (t->steps & 15) == 0)
        PrefSetAppPreferences(CREATOR, 1, 1, t, sizeof(*t), false);
}

/* Give Palm OS an event slice between cooperative handshake calls. */
static Boolean StopRequested(Boolean *quit)
{
    EventType event;
    EvtGetEvent(&event, 1);
    if (event.eType == appStopEvent) *quit = true;
    if (*quit) return true;
    if (event.eType == ctlSelectEvent)
        return event.data.ctlSelect.controlID == 1003;
    if (!SysHandleEvent(&event)) FrmDispatchEvent(&event);
    return false;
}

static void Run(Trace *t, UInt16 timeout, Boolean *quit)
{
    MemSet(t, sizeof(*t), 0);
    t->ticks = timeout;
    GetVersion(t);
    UInt16 tls = 0, net = 0, ifErrors = 0;
    UInt32 caps = 0, rate = SysTicksPerSecond();
    Boolean tlsLoaded = false, tlsOpen = false, netLoaded = false, netOpen = false;
    NetSocketRef socket = -1;
    NetHostInfoBufType names;
    NetHostInfoPtr resolved;
    NetSocketAddrINType address;
    PalmTlsSessionOpenParams params;
    PalmTlsSessionOpenResult result;
    PalmTlsSessionIoParams io;
    PalmTlsSessionIoResult closed;
    Err ignored;
    const Char *outcome = NULL;
    Char failure[28];

    Mark(t, "Opening Palm TLS");
    if (SysLibFind(PALM_TLS_LIB_NAME, &tls)) {
        t->err = SysLibLoad(sysFileTLibrary, PALM_TLS_LIB_CREATOR, &tls);
        if (t->err) goto done;
        tlsLoaded = true;
    }
    t->err = PalmTlsLibOpen(tls);
    if (t->err) goto done;
    tlsOpen = true;
    t->err = PalmTlsLibGetCapabilities(tls, &caps);
    if (t->err) goto done;
    if (!(caps & PALM_TLS_CAP_TLS_1_3) || !(caps & PALM_TLS_CAP_COOPERATIVE_IO)) {
        outcome = "Need TLS 1.3 + coop";
        goto done;
    }

    Mark(t, "Opening network");
    if (SysLibFind("Net.lib", &net)) {
        t->err = SysLibLoad(netLibType, netCreator, &net);
        if (t->err) goto done;
        netLoaded = true;
    }
    t->err = NetLibOpen(net, &ifErrors);
    if (t->err && t->err != netErrAlreadyOpen) goto done;
    t->err = errNone;
    netOpen = true;
    Mark(t, "Resolving Gmail");
    resolved = NetLibGetHostByName(net, HOST, &names, 8L * rate, &t->err);
    if (!resolved || !resolved->addrListP || !resolved->addrListP[0]) goto done;
    MemSet(&address, sizeof(address), 0);
    address.family = netSocketAddrINET;
    address.port = NetHToNS(993);
    MemMove(&address.addr, resolved->addrListP[0], sizeof(address.addr));
    Mark(t, "Connecting TCP");
    socket = NetLibSocketOpen(net, netSocketAddrINET, netSocketTypeStream,
        netSocketProtoIPTCP, 8L * rate, &t->err);
    if (socket < 0 || NetLibSocketConnect(net, socket, (NetSocketAddrType *)&address,
        sizeof(address), 8L * rate, &t->err)) goto done;

    MemSet(&params, sizeof(params), 0);
    params.structSize = sizeof(params);
    params.netRefNum = net;
    params.socket = socket;
    params.protocol = palmTlsProtocolTls13;
    params.verifyMode = palmTlsVerifyNone;
    params.hostnameP = HOST;
    params.timeoutTicks = timeout;
    params.options = PALM_TLS_SESSION_COOPERATIVE;
    MemSet(&io, sizeof(io), 0);
    io.structSize = sizeof(io);
    io.timeoutTicks = timeout;
    io.options = PALM_TLS_IO_COOPERATIVE;
    MemSet(&result, sizeof(result), 0);
    result.structSize = sizeof(result);
    Mark(t, "SessionOpen");
    UInt32 start = TimGetTicks();
    t->err = PalmTlsLibSessionOpen(tls, &params, &result);
    t->openTicks = TimGetTicks() - start;
    for (;;) {
        t->status = result.status;
        t->net = result.netError;
        t->tls = result.tlsError;
        t->platform = result.platformError;
        if (t->err || !result.sessionId || result.status != palmTlsStatusWouldBlock) break;
        if (TimGetTicks() - start >= 20UL * rate || t->steps >= 512) {
            outcome = "Deadline reached";
            break;
        }
        if (StopRequested(quit)) {
            outcome = "Stopped";
            break;
        }
        io.sessionId = result.sessionId;
        ++t->steps;
        Mark(t, "SessionHandshake");
        UInt32 before = TimGetTicks();
        result.structSize = sizeof(result);
        t->err = PalmTlsLibSessionHandshake(tls, &io, &result);
        UInt32 elapsed = TimGetTicks() - before;
        if (elapsed > t->maxStep) t->maxStep = elapsed;
    }
    if (t->err || !result.sessionId ||
        (result.status != palmTlsStatusOk && result.status != palmTlsStatusWouldBlock)) {
        outcome = "Handshake failed";
        goto done;
    }
    MemSet(&closed, sizeof(closed), 0);
    closed.structSize = sizeof(closed);
    if (result.status == palmTlsStatusOk) {
        Mark(t, "SessionClose");
        t->err = PalmTlsLibSessionClose(tls, result.sessionId, &closed);
        outcome = "Handshake OK";
    } else {
        Mark(t, "SessionCancel");
        t->err = PalmTlsLibSessionCancel(tls, result.sessionId, &closed);
    }
    UInt16 expected = result.status == palmTlsStatusOk ?
        palmTlsStatusOk : palmTlsStatusCancelled;
    if (t->err || closed.status != expected) {
        t->status = closed.status;
        t->tls = closed.tlsError;
        t->net = closed.netError;
        t->platform = closed.platformError;
        outcome = "TLS cleanup failed";
    } else if (closed.status == palmTlsStatusCancelled) {
        t->status = closed.status;
        t->net = 0;
        t->tls = 0;
    }

done:
    if (!outcome) {
        StrPrintF(failure, "%s failed", t->stage);
        outcome = failure;
    }
    if (netOpen) Mark(t, "Closing network");
    if (socket >= 0) NetLibSocketClose(net, socket, rate, &ignored);
    if (netOpen) NetLibClose(net, false);
    if (netLoaded) SysLibRemove(net);
    if (tlsOpen) {
        Mark(t, "Closing Palm TLS");
        PalmTlsLibClose(tls);
    }
    if (tlsLoaded) SysLibRemove(tls);
    Mark(t, outcome);
}

UInt32 PilotMain(UInt16 command, void *parameters, UInt16 flags)
{
    (void)parameters;
    (void)flags;
    if (command != sysAppLaunchCmdNormalLaunch) return errNone;
    FormType *form = FrmInitForm(1000);
    if (!form) return errNone;
    FrmSetActiveForm(form);
    FrmDrawForm(form);
    Trace t;
    UInt16 size = sizeof(t);
    if (PrefGetAppPreferences(CREATOR, 1, &t, &size, false) != 1 || size != sizeof(t))
        MemSet(&t, sizeof(t), 0);
    t.stage[sizeof(t.stage)-1] = 0;
    t.version[sizeof(t.version)-1] = 0;
    Boolean previous = t.ticks != 0, quit = false;
    Draw(&t, previous);
    while (!quit) {
        EventType event;
        EvtGetEvent(&event, evtWaitForever);
        if (event.eType == appStopEvent) break;
        if (SysHandleEvent(&event)) continue;
        if (event.eType == ctlSelectEvent) {
            UInt16 button = event.data.ctlSelect.controlID;
            if (button == 1001 || button == 1002) {
                previous = false;
                Run(&t, button == 1001 ? 1 : 15, &quit);
            }
        } else {
            FrmDispatchEvent(&event);
            if (event.eType == frmUpdateEvent) Draw(&t, previous);
        }
    }
    FrmCloseAllForms();
    return errNone;
}
