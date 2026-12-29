"""Validate real TLS 1.3 benchmark profiles and summarize fresh/resumed runs."""
import argparse
import csv
import json
import statistics
import struct
import zipfile
from pathlib import Path

PHASES=('other','context','trust','keyshare','key_agreement','certificate',
        'signature','kdf','finished','record','network','ticket','idle')
ECDHE_PHASES=('other','import','validate','multiply','map')
LOAD_PHASES=('setup','copy','relocate','native','wolf','qualify','other')
TRUST_PHASES=('other','pem','decode','store','cache')
SIGNATURE_PHASES=('other','peer_validation','peer_table','recode','double','add','compare')
SIGNATURE_SOURCES=('other','certificate','certificate_verify')
CASES={f'{cache}_{kind}' for cache in ('nocache','cache')
       for kind in ('full_cold','full_warm','resumed')}
REGRESSIONS={'owned_exact_trust','hostname_mode_and_bad_ca','purge',
             'cancel_opening','cooperative_slot_isolation','tls12_full_and_resumed'}
CASES_68K={'cache_full_cold','cache_full_warm'}
REGRESSIONS_68K={'hostname_and_bad_ca','tls12_full'}
FIELDS={'sample','load_ticks','handshake_ticks','post_ticks','context_reused',
        'session_reused','ticket_ready','frequency'}


def extract(archive, allow_failed=False):
    with zipfile.ZipFile(archive) as backup:
        matches=[backup.read(name) for name in backup.namelist()
                 if not name.endswith('/') and backup.read(name)[:32].split(b'\0')[0]
                 == b'PalmTLS Handshake Results']
    if len(matches)!=1: raise ValueError('expected one handshake results database')
    data=matches[0]
    if data[60:68]!=b'DATAThsb': raise ValueError('invalid handshake database identity')
    count=struct.unpack_from('>H',data,76)[0]
    offsets=[struct.unpack_from('>I',data,78+i*8)[0] for i in range(count)]
    if not offsets or offsets[0]<78+count*8 or offsets!=sorted(set(offsets)):
        raise ValueError('invalid handshake record table')
    offsets.append(len(data))
    text=b''.join(data[a:b] for a,b in zip(offsets,offsets[1:])).decode('ascii')
    if not allow_failed and not text.endswith('# complete handshake-v1\n'):
        raise ValueError('handshake benchmark incomplete')
    return text


def load(text, dragonball=False):
    cases = CASES_68K if dragonball else CASES
    expected_regressions = REGRESSIONS_68K if dragonball else REGRESSIONS
    grouped={}
    profiles={}
    for row in csv.DictReader(line for line in text.splitlines() if not line.startswith('#')):
        name=row.pop('case');values={k:int(v) for k,v in row.items()}
        if set(values)!=FIELDS: raise ValueError('unexpected handshake schema')
        if name not in cases or any(v<0 for v in values.values()) or not values['frequency']:
            raise ValueError('invalid handshake row')
        key=(name,values['sample'])
        if key in grouped: raise ValueError('duplicate handshake row')
        cached=name.startswith('cache_') and not name.endswith('full_cold')
        resumed=name.endswith('_resumed')
        if bool(values['context_reused'])!=cached or bool(values['session_reused'])!=resumed:
            raise ValueError('unexpected context/session reuse')
        if resumed and not values['ticket_ready']: raise ValueError('resumed connection has no ticket')
        if dragonball and values['ticket_ready']: raise ValueError('unexpected TLS 1.3 ticket')
        if any(values[key] not in (0,1) for key in ('context_reused','session_reused','ticket_ready')):
            raise ValueError('invalid handshake flags')
        grouped[key]=values
    if set(grouped)!={(name,sample) for name in cases for sample in range(5)}:
        raise ValueError('missing handshake samples')
    regressions=set()
    for line in text.splitlines():
        if line.startswith('# regression,'):
            _,name,result=line.split(',')
            if name in regressions or name not in expected_regressions or result!='passed':
                raise ValueError('invalid regression result')
            regressions.add(name)
        if line.startswith('# phase,'):
            _,name,sample,period,phase,ticks,calls=line.split(',')
            key=(name,int(sample),int(period),phase)
            if key in profiles or phase not in PHASES or int(period) not in (0,1):
                raise ValueError('invalid/duplicate handshake phase')
            if min(int(ticks),int(calls))<0: raise ValueError('negative phase')
            profiles[key]=(int(ticks),int(calls))
    if regressions!=expected_regressions: raise ValueError('missing handshake regression checks')
    if len(profiles)!=len(grouped)*2*len(PHASES): raise ValueError('unexpected phase rows')
    if len({r['frequency'] for r in grouped.values()})!=1:
        raise ValueError('inconsistent handshake clocks')
    for (name,sample),row in grouped.items():
        for period,column in ((0,'handshake_ticks'),(1,'post_ticks')):
            entries=[profiles.get((name,sample,period,phase)) for phase in PHASES]
            if any(entry is None for entry in entries) or sum(e[0] for e in entries)!=row[column]:
                raise ValueError('incomplete or unbalanced handshake phases')
        # A cached context does no trust parsing; a full handshake must perform
        # key agreement and signature verification, while a resumed one skips certificates.
        if row['context_reused'] and profiles[name,sample,0,'trust'][1]:
            raise ValueError('cached context reparsed trust')
        if not name.endswith('_full_cold') and row['load_ticks']:
            raise ValueError('warm connection unexpectedly reloaded the engine')
        if not profiles[name,sample,0,'keyshare'][1]: raise ValueError('missing keyshare timing')
        if not name.endswith('_resumed') and not profiles[name,sample,0,'signature'][1]:
            raise ValueError('full handshake did not verify a signature')
        if name.endswith('_resumed') and profiles[name,sample,0,'certificate'][1]:
            raise ValueError('resumed handshake processed a certificate')
    load_ecdhe(text, grouped, profiles, dragonball)
    load_startup(text, grouped, profiles)
    load_signature(text, grouped, profiles)
    load_signature_sources(text, grouped, profiles)
    return grouped,profiles


def load_signature(text, rows, profiles):
    return load_signature_detail(text, rows, profiles, 'signature', SIGNATURE_PHASES)


def load_signature_sources(text, rows, profiles):
    return load_signature_detail(text, rows, profiles, 'signature_source', SIGNATURE_SOURCES)


def load_signature_detail(text, rows, profiles, tag, labels):
    details={}
    for line in text.splitlines():
        if not line.startswith('# ' + tag + ','): continue
        _,name,sample,phase,ticks,calls=line.split(',')
        key=(name,int(sample),phase)
        value=(int(ticks),int(calls))
        if key in details or phase not in labels or min(value)<0:
            raise ValueError(f'invalid/duplicate {tag} row')
        details[key]=value
    if details:
        if set(details)!={(name,sample,phase) for name,sample in rows for phase in labels}:
            raise ValueError(f'incomplete {tag} profile')
        for name,sample in rows:
            entries=[details[name,sample,phase] for phase in labels]
            ticks,calls=profiles[name,sample,0,'signature']
            if sum(elapsed for elapsed,_ in entries)!=ticks:
                raise ValueError(f'{tag} ticks do not partition verification')
            if tag=='signature_source' and sum(count for _,count in entries)!=calls:
                raise ValueError('signature source calls do not match verification')
    return details


def load_ecdhe(text, rows, profiles, dragonball=False):
    detailed={}
    for line in text.splitlines():
        if not line.startswith('# ecdhe,'): continue
        _,name,sample,phase,ticks,calls=line.split(',')
        key=(name,int(sample),phase)
        if key in detailed or phase not in ECDHE_PHASES or min(int(ticks),int(calls))<0:
            raise ValueError('invalid/duplicate ECDHE phase')
        detailed[key]=(int(ticks),int(calls))
    if not detailed: return detailed  # Historical 240-byte profiles remain readable.
    expected={(name,sample,phase) for name,sample in rows for phase in ECDHE_PHASES}
    if set(detailed)!=expected: raise ValueError('incomplete ECDHE phases')
    for name,sample in rows:
        if sum(detailed[name,sample,p][0] for p in ECDHE_PHASES)!=profiles[name,sample,0,'key_agreement'][0]:
            raise ValueError('ECDHE phases do not partition key agreement')
        for phase in ECDHE_PHASES:
            ticks,calls=detailed[name,sample,phase]
            # Mapped ARM multiplication includes the affine conversion.
            if not calls and (dragonball or phase!='map' or ticks):
                raise ValueError('ECDHE subphase was not exercised')
    return detailed


def load_startup(text, rows, profiles):
    result={}
    for kind,phases in (('load',LOAD_PHASES),('trust',TRUST_PHASES)):
        data={}
        for line in text.splitlines():
            if not line.startswith('# '+kind+','): continue
            _,case,sample,phase,ticks,calls=line.split(',');key=(case,int(sample),phase)
            if key in data or phase not in phases or min(int(ticks),int(calls))<0:
                raise ValueError('invalid/duplicate startup detail')
            data[key]=(int(ticks),int(calls))
        if data:
            if set(data)!={(case,sample,phase) for case,sample in rows for phase in phases}:
                raise ValueError('incomplete startup details')
            for case,sample in rows:
                expected=rows[case,sample]['load_ticks'] if kind=='load' else profiles[case,sample,0,'trust'][0]
                if sum(data[case,sample,phase][0] for phase in phases)!=expected:
                    raise ValueError('startup detail sum mismatch')
                if kind=='load' and not case.endswith('full_cold') and any(data[case,sample,phase][1] for phase in phases):
                    raise ValueError('warm open has loader calls')
            result[kind]=data
    if result and set(result)!={'load','trust'}: raise ValueError('partial startup extension')
    return result


def tls12_samples(text):
    samples = {}
    for line in text.splitlines():
        if line.startswith('# tls12_full,'):
            _, mode, index, ticks, frequency = line.split(',')
            key = (mode, int(index))
            if key in samples or int(ticks) <= 0 or int(frequency) <= 0:
                raise ValueError('invalid TLS 1.2 timing')
            samples[key] = int(ticks) * 1000 / int(frequency)
    if samples and set(samples) != {(m,i) for m in ('disabled','enabled') for i in range(5)}:
        raise ValueError('incomplete TLS 1.2 timings')
    return samples


def validate_server(path, dragonball=False, group=None, client_hellos=1, timed_tls12=False):
    server=[json.loads(line) for line in path.read_text().splitlines()]
    successful=[r for r in server if r.get('request')=='probe\n']
    if group and any(r.get('group') != group or r.get('client_hellos') != client_hellos
                     for r in successful):
        raise ValueError('server reported an unexpected TLS 1.3 group or ClientHello count')
    if dragonball:
        if len(successful) != 10 or any(r.get('version') != 'TLSv1.3' or
            r.get('resumed') or r.get('cipher') != 'TLS_AES_128_GCM_SHA256'
            for r in successful):
            raise ValueError('server did not confirm ten full TLS 1.3 AES-GCM connections')
        legacy = [r for r in server if r.get('request') == 'check\n']
        if len(legacy) != 1 or legacy[0].get('version') != 'TLSv1.2' or legacy[0].get('resumed'):
            raise ValueError('server did not confirm the full TLS 1.2 regression')
        return successful[0]['cipher']
    if len(successful)!=30 or sum(r['resumed'] for r in successful)!=10:
        raise ValueError('server did not confirm 20 full and 10 resumed TLS 1.3 connections')
    if any(r.get('version')!='TLSv1.3' or r.get('cipher') not in
           ('TLS_AES_128_GCM_SHA256','TLS_CHACHA20_POLY1305_SHA256') for r in successful):
        raise ValueError('unexpected server protocol/cipher')
    if len({r['cipher'] for r in successful})!=1:
        raise ValueError('handshake samples negotiated different ciphers')
    legacy=[r for r in server if r.get('version')=='TLSv1.2' and r.get('request')=='check\n']
    # Historical workloads have only the full/resumed pair. New runs add
    # ten timed opens, a warm-up and a full connection after CA rejection.
    if len(legacy)!=(14 if timed_tls12 else 2) or sum(r['resumed'] for r in legacy)!=1:
        raise ValueError('server did not confirm TLS 1.2 full/resumed regressions')
    return successful[0]['cipher']


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=Path)
    p.add_argument('--server-log',type=Path)
    p.add_argument('--dragonball',action='store_true')
    p.add_argument('--group',choices=('p256','x25519'))
    p.add_argument('--client-hellos',type=int,choices=(1,2),default=1)
    profile=p.add_mutually_exclusive_group()
    profile.add_argument('--signature',action='store_true',help='summarize the detailed signature profile')
    profile.add_argument('--signature-sources',action='store_true',help='summarize certificate and live signature time')
    args=p.parse_args()
    raw=args.input.read_text()
    rows,profiles=load(raw,args.dragonball)
    legacy=tls12_samples(raw)
    cases=sorted(CASES_68K if args.dragonball else CASES)
    if args.signature or args.signature_sources:
        reader,labels=(load_signature_sources,SIGNATURE_SOURCES) if args.signature_sources else (
            load_signature,SIGNATURE_PHASES)
        detail=reader(raw,rows,profiles)
        if not detail:
            p.error('input has no detailed signature profile')
        print('case,phase,median_ms,median_calls')
        for case in cases:
            for phase in labels:
                samples=[(detail[name,i,phase], row['frequency'])
                         for (name,i),row in rows.items() if name==case]
                times=[ticks*1000/frequency for (ticks,_),frequency in samples]
                calls=[count for (_,count),_ in samples]
                print(f'{case},{phase},{statistics.median(times):.1f},{statistics.median(calls):g}')
    else:
        print('case,median_handshake_ms,min_ms,max_ms,median_load_ms')
        for case in cases:
            samples=[r for (name,_),r in rows.items() if name==case]
            ms=[r['handshake_ticks']*1000/r['frequency'] for r in samples]
            loads=[r['load_ticks']*1000/r['frequency'] for r in samples]
            print(f'{case},{statistics.median(ms):.1f},{min(ms):.1f},{max(ms):.1f},{statistics.median(loads):.1f}')
    if legacy and not (args.signature or args.signature_sources):
        for mode in ('disabled','enabled'):
            times = [legacy[mode,i] for i in range(5)]
            print(f'# TLS 1.2 full, signature cache {mode}, median {statistics.median(times):.1f} ms')
    if args.server_log:
        validate_server(args.server_log,args.dragonball,args.group,args.client_hellos,
                        timed_tls12=bool(legacy))
        if args.dragonball:
            print('# server independently confirmed ten full TLS 1.3 and one full TLS 1.2 connection')
        else:
            print('# server independently confirmed 20 full and 10 resumed TLS 1.3 connections')

if __name__=='__main__': main()
