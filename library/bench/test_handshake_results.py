"""Check the handshake reader rejects false reuse and incomplete profiles."""
import unittest
from handshake_results import (
    CASES, CASES_68K, ECDHE_PHASES, LOAD_PHASES, PHASES, REGRESSIONS,
    REGRESSIONS_68K, TRUST_PHASES, load, tls12_samples,
)


def fixture(dragonball=False):
    text='case,sample,load_ticks,handshake_ticks,post_ticks,context_reused,session_reused,ticket_ready,frequency\n'
    for case in sorted(CASES_68K if dragonball else CASES):
        cached=case.startswith('cache_') and not case.endswith('full_cold')
        resumed=case.endswith('_resumed')
        for sample in range(5):
            text+=f'{case},{sample},0,10,1,{int(cached)},{int(resumed)},{int(not dragonball)},100\n'
            for period in range(2):
                for phase in PHASES:
                    ticks=(1 if period else 10) if phase=='other' else 0
                    calls=0
                    if phase=='other' or phase=='keyshare': calls=1
                    if not cached and phase=='trust': calls=1
                    if not resumed and phase in ('signature','certificate'): calls=1
                    text+=f'# phase,{case},{sample},{period},{phase},{ticks},{calls}\n'
    for name in sorted(REGRESSIONS_68K if dragonball else REGRESSIONS):
        text+=f'# regression,{name},passed\n'
    return text+'# complete handshake-v1\n'


class HandshakeResultsTests(unittest.TestCase):
    def test_tls12_signature_timings(self):
        rows = [f'# tls12_full,{mode},{i},14,100'
                for mode in ('disabled','enabled') for i in range(5)]
        self.assertEqual(tls12_samples(fixture()), {})
        samples = tls12_samples('\n'.join(rows))
        self.assertEqual(samples['enabled',4], 140)
        for invalid in (rows[:-1], rows+[rows[0]], rows[:-1]+['# tls12_full,enabled,4,14,0']):
            with self.assertRaises(ValueError):
                tls12_samples('\n'.join(invalid))

    def test_complete(self):
        rows,phases=load(fixture())
        self.assertEqual(len(rows),30)
        self.assertEqual(len(phases),780)

    def test_dragonball_requires_full_handshakes_without_tickets(self):
        text=fixture(dragonball=True)
        rows,phases=load(text,dragonball=True)
        self.assertEqual(len(rows),10)
        self.assertEqual(len(phases),260)
        with self.assertRaises(ValueError):
            load(text)
        with self.assertRaisesRegex(ValueError,'unexpected TLS 1.3 ticket'):
            load(text.replace('cache_full_warm,0,0,10,1,1,0,0,100',
                              'cache_full_warm,0,0,10,1,1,0,1,100'),dragonball=True)

    def test_detailed_ecdhe(self):
        def detailed(dragonball=False):
            cases=CASES_68K if dragonball else CASES
            return fixture(dragonball)+''.join(
                f'# ecdhe,{case},{sample},{phase},0,1\n'
                for case in cases for sample in range(5) for phase in ECDHE_PHASES)
        text=detailed()
        load(text)
        load(text.replace(',map,0,1', ',map,0,0'))
        with self.assertRaisesRegex(ValueError,'subphase was not exercised'):
            load(detailed(True).replace(',map,0,1', ',map,0,0'),dragonball=True)
        with self.assertRaises(ValueError):
            load(text.replace(',multiply,0,1', ',multiply,1,1'))
        with self.assertRaises(ValueError):
            load(text.replace(',multiply,0,1', ',multiply,0,0'))
        with self.assertRaisesRegex(ValueError,'subphase was not exercised'):
            load(text.replace(',map,0,1', ',map,1,0')
                     .replace(',0,key_agreement,0,0', ',0,key_agreement,1,1')
                     .replace(',0,other,10,1', ',0,other,9,1'))
        with self.assertRaises(ValueError):
            load(text+'# ecdhe,cache_resumed,0,map,0,1\n')

    def test_startup_details(self):
        text=fixture()
        for case in CASES:
            for sample in range(5):
                for kind,phases in (('load',LOAD_PHASES),('trust',TRUST_PHASES)):
                    for phase in phases:
                        text+=f'# {kind},{case},{sample},{phase},0,0\n'
        load(text)
        with self.assertRaises(ValueError):
            load(text+'# load,cache_full_warm,0,copy,0,0\n')
        with self.assertRaises(ValueError):
            load(text.replace(',pem,0,0', ',pem,1,0'))
        with self.assertRaises(ValueError):
            load(text.replace('# load,cache_full_warm,0,copy,0,0', '# load,cache_full_warm,0,copy,0,1'))

    def test_false_resume(self):
        with self.assertRaises(ValueError):
            load(fixture().replace('cache_resumed,0,0,10,1,1,1','cache_resumed,0,0,10,1,1,0'))

    def test_mismatched_phase_sum(self):
        with self.assertRaises(ValueError):
            load(fixture().replace('0,other,10,1','0,other,9,1'))

    def test_missing_regressions(self):
        with self.assertRaises(ValueError):
            load('\n'.join(line for line in fixture().splitlines() if '# regression,purge,' not in line))

    def test_incomplete_samples(self):
        with self.assertRaises(ValueError):
            load('\n'.join(line for line in fixture().splitlines() if not line.startswith('cache_full_cold,0,')))

    def test_cached_context_reparsed_trust(self):
        with self.assertRaises(ValueError):
            load(fixture().replace('cache_full_warm,0,0,trust,0,0','cache_full_warm,0,0,trust,0,1'))

if __name__=='__main__': unittest.main()
