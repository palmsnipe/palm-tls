"""Check the root-only RSA issuer matrix without an emulator or network."""
from pathlib import Path
import runpy
import shutil
import ssl
import subprocess
import tempfile
import unittest

server = runpy.run_path(str(Path(__file__).with_name('handshake-server.py')))


@unittest.skipUnless(shutil.which('openssl'), 'requires the fixture generator OpenSSL CLI')
class IssuerChainTests(unittest.TestCase):
    def test_root_only(self):
        for bits, digest in ((2048, 'sha256'), (3072, 'sha256'),
                             (4096, 'sha256'), (4096, 'sha384')):
            with self.subTest(bits=bits, digest=digest), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                metadata = server['fixtures'](d, 19443, 1, rsa_chain=bits, issuer_hash=digest)
                self.assertEqual(metadata['rsa_root_bits'], bits)
                self.assertEqual(metadata['issuer_hash'], digest)
                self.assertEqual((d/'trust.pem').read_bytes(), (d/'root0.pem').read_bytes())
                issuer = (d/'intermediate.pem').read_text()
                leaf = ssl.DER_cert_to_PEM_cert((d/'server.der').read_bytes())
                self.assertEqual((d/'server.pem').read_text(), leaf + issuer)
                (d/'leaf.pem').write_text(leaf)
                for name, size in [('root0', bits), ('intermediate', 2048)]:
                    text = subprocess.check_output(
                        ['openssl', 'x509', '-in', name+'.pem', '-text', '-noout'],
                        cwd=d, text=True)
                    self.assertIn('rsaEncryption', text)
                    if name == 'intermediate':
                        self.assertIn(digest + 'WithRSAEncryption', text)
                    self.assertIn(f'({size} bit', text)

                def verify(trust='trust.pem', intermediate='intermediate.pem'):
                    args = ['openssl', 'verify', '-purpose', 'sslserver', '-CAfile', trust]
                    if intermediate:
                        args.extend(['-untrusted', intermediate])
                    return subprocess.run(args + ['leaf.pem'], cwd=d, capture_output=True)

                valid = verify()
                self.assertEqual(valid.returncode, 0, valid.stderr)
                self.assertNotEqual(verify(trust='root1.pem').returncode, 0)
                self.assertNotEqual(verify(intermediate=None).returncode, 0)
                # A different signature must fail even with the matching issuer name and key.
                changed = bytearray(ssl.PEM_cert_to_DER_cert(issuer))
                changed[-1] ^= 1
                (d/'bad.pem').write_text(ssl.DER_cert_to_PEM_cert(changed))
                self.assertNotEqual(verify(intermediate='bad.pem').returncode, 0)
