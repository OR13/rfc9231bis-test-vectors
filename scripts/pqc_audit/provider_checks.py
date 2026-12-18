"""Independent primitive checks. Only Python parses the XML fixtures."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from Crypto.PublicKey import MLKEM
from lxml import etree

from xmlsec_vectors import xwing
from xmlsec_vectors.common import ROOT, DS, DRAFT, b64, un64, xml_un64, save
from xmlsec_vectors.extended_xml import canonical

SOURCE = Path(__file__).with_name('providers')


def vectors(name):
    return json.loads((ROOT / 'vectors' / f'{name}.json').read_text())['vectors']


def inputs():
    primitives = {v['id']: v for v in vectors('primitives')}
    for v in vectors('extended-xml-signatures') + vectors('pq-boundaries'):
        key = primitives[v['primitive_id']]
        if not key['id'].startswith('ml-dsa-'):
            continue
        root = etree.parse(str(ROOT / 'vectors' / v['file']))
        message = canonical(root.find('.//{%s}SignedInfo' % DS))
        assert b64(message) == v['canonical_signed_info_base64']
        signature = xml_un64(root.findtext('.//{%s}SignatureValue' % DS))
        yield dict(ID=v.get('id', key['id']), Algorithm=key['algorithm'],
                   PK=b64(bytes.fromhex(key['public_key_hex'])), Message=b64(message),
                   Context=b64(bytes.fromhex(v['application_context_hex'])), Signature=b64(signature))
    for v in [p for p in primitives.values() if p['kind'] == 'kem'] + vectors('xwing'):
        ct = bytes.fromhex(v['ciphertext_hex'])
        if v['uri'] == xwing.URI:
            assert xwing.read_ciphertext((ROOT / 'vectors' / v['file']).read_bytes()) == ct
        yield dict(ID=v['id'], Algorithm=v['uri'].split('#')[1],
                   Seed=b64(bytes.fromhex(v['seed_hex'])), Ciphertext=b64(ct))


def verify(cases, results):
    known = {v['id']: v for v in vectors('primitives') + vectors('xwing')}
    passed = []
    for case, row in zip(cases, results, strict=True):
        name = case['ID']
        assert name == row['ID']
        if 'Signature' in case:
            assert row['Verified'] and not row['WrongContext'] and not row['Tampered'], name
        else:
            assert un64(row['PK']).hex() == known[name]['public_key_hex'], name
            assert un64(row['Secret']).hex() == known[name]['shared_secret_hex'], name
            seed, ct = un64(case['Seed']), un64(row['FreshCT'])
            if case['Algorithm'] == 'x-wing':
                secret = xwing.decapsulate(seed, ct)
            else:
                param = getattr(MLKEM, name.upper().replace('-', '_'))
                secret = MLKEM.construct(param_set=param, seed=seed)._decaps(ct)
            assert secret == un64(row['FreshSecret']), name
        passed.append(name)
    return passed


def main():
    if not __debug__:
        raise RuntimeError('Run with Python assertions enabled')
    cases = list(inputs())
    assert len({c['ID'] for c in cases}) == len(cases) == 27
    report = {'draft': DRAFT, 'providers': {}, 'scope': 'Primitive checks with Python XML adapter'}
    report['versions'] = {
        'CIRCL': subprocess.check_output(['go', 'list', '-m', 'github.com/cloudflare/circl'],
                                        cwd=SOURCE, text=True).strip().split()[-1],
        'Noble': json.loads((SOURCE / 'package.json').read_text())['dependencies']['@noble/post-quantum'],
        'Go': subprocess.check_output(['go', 'version'], text=True).strip(),
        'Node': subprocess.check_output(['node', '--version'], text=True).strip(),
    }
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        for file in ('package.json', 'package-lock.json', 'noble.mjs'):
            shutil.copy(SOURCE / file, work)
        subprocess.run(['npm', 'ci', '--ignore-scripts', '--no-audit', '--no-fund'], cwd=work, check=True)
        for name, cmd, cwd in [('CIRCL', ['go', 'run', '-mod=readonly', '.'], SOURCE),
                               ('Noble', ['node', 'noble.mjs'], work)]:
            output = subprocess.check_output(cmd, cwd=cwd, input=json.dumps(cases), text=True, timeout=120)
            passed = verify(cases, json.loads(output))
            print(name, len(passed), 'passed')
            report['providers'][name] = dict(passed=passed)
    save('docs/provider-checks.json', report)


if __name__ == '__main__':
    main()
