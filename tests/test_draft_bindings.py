"""Check the dashboard against the archived draft and actual XML bytes."""
import json
import re

import pytest
from Crypto.PublicKey import MLKEM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree

from scripts.build_pages import URIS
from scripts.check_libxmlsec_mlkem import key_node
from xmlsec_vectors.common import ROOT, DS, ENC, M21, M26, DRAFT_SOURCE, xml_un64
from xmlsec_vectors.context import resolve_context
from xmlsec_vectors.santuario_interop import child, ciphertext, XENC11, GHC

VECTORS = ROOT / 'vectors'
INDEX = DRAFT_SOURCE.read_text().split('\n5.2.  Index by URI\n')[1].split('\n6. ')[0]
DSA = {44: (1312, 2420), 65: (1952, 3309), 87: (2592, 4627)}
KEM = {512: (800, 768), 768: (1184, 1088), 1024: (1568, 1568)}


def vectors(name):
    return json.loads((VECTORS / f'{name}.json').read_text())['vectors']


PRIMITIVES = {v['id']: v for v in vectors('primitives')}
SIGNED = [v for v in vectors('extended-xml-signatures') + vectors('pq-boundaries')
          if v['primitive_id'].startswith('ml-dsa-')]


def indexed(uri, section, role):
    assert uri.startswith('http://www.w3.org/')
    path = re.escape(uri.removeprefix('http://www.w3.org/'))
    assert re.search(rf'(?m)^ +{path} +{re.escape(section)} +{role} *$', INDEX), uri


def test_dashboard_uris():
    bindings = {
        'dsa': ('3.3.15', 'SignatureMethod'), 'rsa': ('3.3.2', 'SignatureMethod'),
        'kem': ('3.6.9', 'EncryptionMethod'), 'xwing': ('3.6.11', 'EncryptionMethod'),
        **dict.fromkeys(('oaep', 'aes'), ('[XMLENC11]', 'EncryptionMethod')),
        **dict.fromkeys(('generic', 'rsaes', 'ecies'), ('[GENERIC]', 'Generic Hybrid')),
    }
    assert bindings.keys() == URIS.keys()
    for name, (section, role) in bindings.items():
        indexed(URIS[name], section, role)
    assert URIS['dsa'] == M26 + 'ml-dsa-65'
    assert URIS['kem'] == M26 + 'ml-kem-768'
    assert URIS['xwing'] == M26 + 'x-wing'
    assert len(SIGNED) == 21


@pytest.mark.parametrize('case', SIGNED, ids=lambda v: v['file'])
def test_ml_dsa_signed_context(case):
    level = int(case['primitive_id'].split('-')[2])
    uri = M26 + f'ml-dsa-{level}'
    indexed(uri, '3.3.15', 'SignatureMethod')
    root = etree.parse(str(VECTORS / case['file'])).getroot()
    root = child(root, DS, 'Signature')
    method = child(child(root, DS, 'SignedInfo'), DS, 'SignatureMethod')
    assert method.get('Algorithm') == case['uri'] == uri
    context = bytes.fromhex(case['application_context_hex'])
    assert resolve_context(etree.tostring(method, encoding='unicode'), context) == context
    assert len(method) == int(bool(context) or 'explicit-empty' in case['file'])
    if len(method):
        assert method[0].tag == f'{{{M26}}}SignatureContext'
    public = bytes.fromhex(PRIMITIVES[case['primitive_id']]['public_key_hex'])
    signature = xml_un64(child(root, DS, 'SignatureValue').text)
    assert (len(public), len(signature)) == DSA[level]


@pytest.mark.parametrize('level', KEM)
@pytest.mark.parametrize('producer', ['rust', 'libxmlsec'])
def test_native_ml_kem_cipherdata(level, producer):
    uri = M26 + f'ml-kem-{level}'
    indexed(uri, '3.6.9', 'EncryptionMethod')
    vector = PRIMITIVES[f'ml-kem-{level}']
    root = etree.parse(str(VECTORS / f'encryption/ml-kem-{level}-{producer}.xml')).getroot()
    key = key_node(root)
    assert child(key, ENC, 'EncryptionMethod').get('Algorithm') == vector['uri'] == uri
    assert child(root, ENC, 'EncryptionMethod').get('Algorithm') == URIS['aes']
    enc, payload = ciphertext(key), ciphertext(root)
    assert (len(bytes.fromhex(vector['public_key_hex'])), len(enc)) == KEM[level]
    secret = MLKEM.import_key(vector['private_key_pem'])._decaps(enc)
    assert len(secret) == 32
    plaintext = AESGCM(secret).decrypt(payload[:12], payload[12:], None)
    assert plaintext == f'<Interop>PUBLIC native ML-KEM-{level} exchange</Interop>'.encode()


def test_classical_controls():
    rsa = PRIMITIVES['rsa-sha256']
    assert (rsa['uri'], rsa['padding'], rsa['hash']) == (URIS['rsa'], 'pkcs1v15', 'sha256')
    root = etree.parse(str(VECTORS / 'encryption/rsa-gcm.xml')).getroot()
    assert child(key_node(root), ENC, 'EncryptionMethod').get('Algorithm') == URIS['oaep']
    assert child(root, ENC, 'EncryptionMethod').get('Algorithm') == URIS['aes']


def test_ghc_hkdf_parameters():
    indexed(M21 + 'hkdf', '3.8.1', 'KeyDerivation')
    root = etree.parse(str(VECTORS / 'santuario/ml-kem-768.xml')).getroot()
    method = child(key_node(root), ENC, 'EncryptionMethod')
    assert method.get('Algorithm') == URIS['generic']
    kem = child(child(method, GHC, 'GenericHybridCipherMethod'), GHC, 'KeyEncapsulationMethod')
    assert kem.get('Algorithm') == URIS['kem']
    kdf = child(kem, XENC11, 'KeyDerivationMethod')
    assert kdf.get('Algorithm') == M21 + 'hkdf'
    params = child(kdf, M21, 'HKDFParams')
    assert [p.tag for p in params] == [f'{{{M21}}}{name}' for name in ('PRF', 'Salt', 'Info', 'KeyLength')]
    assert int(params[-1].text) == 32
