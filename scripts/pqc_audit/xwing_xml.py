"""Probe only X-Wing key loading and URI recognition, never a custom XML profile."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from scripts.pqc_audit.exchanges import generate
from xmlsec_vectors import xwing
from xmlsec_vectors.common import ROOT, save

SCRIPT = Path(__file__).parent
BUILD = ROOT / '.interop'


def make_input(folder):
    rows = generate(folder)
    # Public test key verbatim from draft-connolly-cfrg-xwing-kem-11 Appendix D.
    (folder/'xwing.pem').write_text("""-----BEGIN PRIVATE KEY-----
MDQCAQAwDQYLKwYBBAGD5i2ByHoEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----
""")
    # The existing control only drives CLI initialization. A mismatch at
    # decryption would be inconclusive. Require an explicit key-load error.
    control = next(row for row in rows if row['id'] == 'rsa-gcm')
    rows = [control, dict(control, id='x-wing', key='xwing.pem')]
    (folder/'encryption-manifest.json').write_text(json.dumps(rows))


def main():
    if not __debug__:
        raise RuntimeError('Run with assertions enabled')
    errors = {'libxmlsec': 'unsupported private key algorithm',
              'xml-sec': 'unsupported private key in <fixtures>/xwing.pem',
              'bergshamra': 'unable to auto-detect key format'}
    binaries = {'libxmlsec': BUILD/'build-kem/apps/xmlsec1',
                'xml-sec': BUILD/'xml-sec/target/release/xmlsec1',
                'bergshamra': BUILD/'bergshamra/target/release/bergshamra'}
    live = json.loads((ROOT/'docs/pqc-exchanges.json').read_text())['live_exchanges']
    results = {}
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)/'fixtures'
        make_input(folder)
        for name, binary in binaries.items():
            pin = 'libxmlsec-kem' if name == 'libxmlsec' else name
            assert hashlib.sha256(binary.read_bytes()).hexdigest() == live['execution']['native_binary_sha256'][pin]
            raw = subprocess.check_output([sys.executable, SCRIPT/'exchange-native.py', name,
                                           binary, folder], timeout=60)
            rows = {row['id']: row for row in json.loads(raw)['results']}
            assert rows['rsa-gcm']['result'] == 'decrypted'
            row = rows['x-wing']
            assert row['result'] == 'rejected' and errors[name] in row['diagnostic'], row
            results[name] = dict(profile='PKCS#8 key import only', control='RSA-GCM',
                                 result='rejected', diagnostic=row['diagnostic'])
        java = BUILD/'pqc-audit/santuario-main'
        commit = subprocess.check_output(['git','rev-parse','HEAD'], cwd=java, text=True).strip()
        assert commit == live['santuario-provenance']['commit']
        outcome = subprocess.check_output(['java','-cp',java/'target/classes',SCRIPT/'XWingUri.java'],
                                          text=True, timeout=30).strip()
        assert outcome in ('accepted','rejected')
        results['santuario'] = dict(profile='GHC URI validation only', control='ML-KEM-768 URI',
                                    result='untested' if outcome == 'accepted' else 'rejected',
                                    diagnostic=f'Santuario KeyUtils {outcome} the X-Wing URI. No decryption attempted.')
    save('docs/xwing-xml.json', dict(uri=xwing.URI, key_source='draft-connolly-cfrg-xwing-kem-11 Appendix D',
                                       santuario_commit=commit, results=results))


if __name__ == '__main__':
    main()
