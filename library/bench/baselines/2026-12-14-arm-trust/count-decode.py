#!/usr/bin/env python3
"""Compare linked ParseCert results and count native X.509 template decodes."""
import argparse
from pathlib import Path
import runpy
import struct

import unicorn as uc

# Reuse the date, malformed input, alignment, allocation, disabled ARM and
# native failure checks as well as the complete decoded-object comparison.
base = Path(__file__).resolve().parents[1] / '2026-12-11-arm-x509/count-decode.py'
probe = runpy.run_path(str(base))
from crypto_oracle_test import Arm, ERROR, LEFT, OUTPUT, SUCCESS

X509 = 25
TEMPLATE_SIZE = 32 * 4
SCRATCH_END = OUTPUT + 32 * 12


class SharedArm(Arm):
    # Keep the ARM image clear of the 68K harness's 0x101000 input buffer.
    CODE = 0x500000


class TrustDecode(probe['Decode']):
    arm_class = SharedArm

    def __init__(self, build, nm, model, expect_x509):
        super().__init__(build, nm, model)
        self.expect_x509 = expect_x509
        self.measuring = True
        self.roots = set()
        # Mirror the linked read-only template and each guest DER buffer at
        # their original Palm addresses. No pointer patching in the request.
        self.template = self.symbols['x509CertASN']
        page = self.template & ~4095
        size = (self.template + TEMPLATE_SIZE - page + 4095) & ~4095
        machine = self.arm.machine
        machine.mem_map(page, size, uc.UC_PROT_READ)
        machine.mem_write(self.template, bytes(self.cpu.mem_read(self.template, TEMPLATE_SIZE)))
        machine.mem_map(self.INPUT, self.CERT - self.INPUT, uc.UC_PROT_READ)
        machine.hook_add(uc.UC_HOOK_MEM_READ, self.check_read,
                         begin=page, end=page + size - 1)
        machine.hook_add(uc.UC_HOOK_MEM_READ, self.check_read,
                         begin=self.INPUT, end=self.CERT - 1)

    def check_read(self, cpu, kind, address, size, value, data):
        assert (self.start <= address <= self.end - size or
                self.template <= address <= self.template + TEMPLATE_SIZE - size), (
                    'native read outside DER or template', hex(address), size)

    def call_armlet(self, req):
        if req[3] != X509:
            return super().call_armlet(req)
        self.calls[X509] += 1
        assert self.expect_x509 and self.calls[X509] == 1
        assert req[:LEFT] == bytes((1, 0, 0, X509))
        assert struct.unpack_from('>4I', req, LEFT) == (
            self.start, self.end - self.start, 0, self.template)
        if self.fail_native:
            # The scanner may fail after touching the request. Never consume
            # scratch from a failed call, even if it held a previous result.
            req[OUTPUT:SCRATCH_END] = b'\xa5' * (SCRATCH_END - OUTPUT)
            return ERROR
        before = bytes(req)
        status = self.arm.invoke(req)
        assert status in (SUCCESS, ERROR), status
        assert req[:OUTPUT] == before[:OUTPUT] and req[SCRATCH_END:] == before[SCRATCH_END:]
        self.decoded = status == SUCCESS
        return status

    def disable_counts(self):
        super().disable_counts()
        self.measuring = False

    def run(self, der, skew=0, enabled=True, fail_native=False, fail_size=None):
        self.decoded = False
        if self.measuring:
            self.roots.add(der)
        if der:
            self.arm.machine.mem_write(self.INPUT + skew, bytes(der))
        outcome, metrics = super().run(der, skew, enabled, fail_native, fail_size)
        metrics['x509_calls'] = self.calls[X509]
        metrics['x509_success'] = int(self.decoded)
        if self.expect_x509 and enabled and not fail_native and not fail_size and der in self.roots:
            assert self.decoded, ('benchmark root missed the native X.509 path', skew)
        if self.expect_x509 and fail_native:
            assert self.calls[X509] == 1 and not self.decoded
        return outcome, metrics


def main():
    if not __debug__:
        raise SystemExit('Keep assertions enabled to verify the measurements')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('nm', type=Path)
    parser.add_argument('trust', type=Path, nargs='+',
                        help='Benchmark PEM bundles dated 2020-01-01 to 2040-01-01')
    args = parser.parse_args()
    probe['compare'](args, lambda path, nm, model:
                     TrustDecode(path, nm, model, path == args.candidate))


if __name__ == '__main__':
    main()
