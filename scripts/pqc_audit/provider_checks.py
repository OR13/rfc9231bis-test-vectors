"""Independent primitive checks. Only Python parses the XML fixtures."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from Crypto.PublicKey import MLKEM
from lxml import etree

from scripts.check_libxmlsec_mlkem import key_node, GCM
from xmlsec_vectors.santuario_interop import XENC, child, check_algorithm, ciphertext
from xmlsec_vectors import xwing
from xmlsec_vectors.common import ROOT, DS, DRAFT, b64, un64, xml_un64, save, openssl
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


def classical_inputs():
    rsa = next(v for v in vectors('primitives') if v['id'] == 'rsa-sha256')
    control = json.loads((ROOT/'vectors/harness-controls.json').read_text())['controls'][0]['primitive']
    root = etree.parse(str(ROOT/'vectors/encryption/rsa-gcm.xml')).getroot()
    key = key_node(root)
    check_algorithm(child(key, XENC, 'EncryptionMethod'), XENC + 'rsa-oaep-mgf1p')
    check_algorithm(child(root, XENC, 'EncryptionMethod'), GCM)
    return rsa, control['private_key_pem'], ciphertext(key), ciphertext(root), b'<Interop>PUBLIC cross-stack encryption</Interop>'


def bouncy_checks(cases, report):
    jar = Path(os.environ.get('PQC_BCPROV', Path.home()/'.m2/repository/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar'))
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    live = json.loads((ROOT/'docs/pqc-exchanges.json').read_text())['live_exchanges']
    if digest != live['xwing']['bcprov_sha256']:
        raise ValueError('Bouncy Castle jar differs from the pinned live run')
    report['versions'].update({'Bouncy Castle': '1.87', 'bcprov_sha256': digest,
                               'Java': subprocess.check_output(['java', '--version'], text=True).splitlines()[0]})
    rsa, private, wrapped, data, plaintext = classical_inputs()
    def der(pem):
        return ''.join(pem.splitlines()[1:-1])
    lines = []
    for case in cases:
        fields = ('PK', 'Message', 'Context', 'Signature') if 'Signature' in case else ('Seed', 'Ciphertext')
        lines.append([case['ID'], case['Algorithm'], *(case[f] for f in fields)])
    lines.append(['rsa-sha256', 'rsa-sha256', der(rsa['public_key_pem']),
                  b64(bytes.fromhex(rsa['message_hex'])), rsa['signature_base64']])
    lines.append(['rsa-gcm', 'rsa-gcm', der(private), b64(wrapped), b64(data), b64(plaintext)])
    output = subprocess.check_output(['java', '-cp', jar, SOURCE/'BouncyChecks.java'],
                                     input=''.join('\t'.join(row)+'\n' for row in lines),
                                     text=True, timeout=120).splitlines()
    kems, results, passed = [], [], []
    for line, result in zip(lines, output, strict=True):
        name, *values = result.split('\t')
        assert name == line[0]
        if line[1].startswith(('ml-kem-', 'x-wing')):
            kems.append(next(c for c in cases if c['ID'] == name))
            results.append(dict(ID=name, **dict(zip(('PK','Secret','FreshCT','FreshSecret'), values, strict=True))))
        else:
            assert not values
            passed.append(name)
    passed.extend(verify(kems, results))
    report['providers']['Bouncy Castle'] = dict(passed=passed)
    print('Bouncy Castle', len(passed), 'passed')


def openssl_checks(report, work):
    from xmlsec_vectors.openssl_evp import evp, Rejected
    from xmlsec_vectors.openssl_verify import verify_openssl
    passed = []
    for v in vectors('primitives'):
        if v['id'] == 'rsa-sha256' or v['id'].startswith(('ml-dsa-', 'ml-kem-')):
            verify_openssl(v)
            passed.append(v['id'])
    _, pem, wrapped, content, plaintext = classical_inputs()
    key = work/'public-fixture.pem'
    key.write_text(pem)
    cek = openssl('pkeyutl', '-decrypt', '-inkey', key, '-pkeyopt', 'rsa_padding_mode:oaep',
                  '-pkeyopt', 'rsa_oaep_md:sha1', data=wrapped).stdout
    assert len(cek) == 32
    def decrypt(value):
        return evp().crypt('AES-256-GCM', cek, value[12:-16], value[:12], aad=b'', tag=value[-16:], decrypt=True)
    assert decrypt(content) == plaintext
    try:
        decrypt(content[:-1]+bytes([content[-1]^1]))
    except Rejected:
        pass
    else:
        raise AssertionError('OpenSSL accepted a changed tag')
    passed.append('rsa-gcm')
    report['versions']['OpenSSL'] = openssl('version').stdout.decode().strip()
    report['providers']['OpenSSL'] = dict(passed=passed)
    print('OpenSSL', len(passed), 'passed')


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
        bouncy_checks(cases, report)
        openssl_checks(report, work)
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
