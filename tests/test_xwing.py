"""CFRG Appendix C KATs and XML draft -12 §3.6.11 CipherData checks."""
import json
import pytest
from lxml import etree

from xmlsec_vectors.common import ROOT, DRAFT_SOURCE, b64
from xmlsec_vectors.xwing import URI, public_key, encapsulate, decapsulate, read_ciphertext

VECTORS = ROOT / 'vectors'
CASES = json.loads((VECTORS / 'xwing.json').read_text())['vectors']


def test_xwing_inventory():
    assert URI in DRAFT_SOURCE.read_text()
    coverage = json.loads((VECTORS / 'coverage.json').read_text())['algorithms']
    entry = next(row for row in coverage if row['uri'] == URI)
    assert entry['section'] == '3.6.11' and entry['status'] == 'implemented'
    assert entry['primitive_vector_ids'] == [v['id'] for v in CASES] == ['x-wing-1', 'x-wing-2', 'x-wing-3']


@pytest.mark.parametrize('v', CASES, ids=lambda v: v['id'])
def test_xwing_known_answer(v):
    seed, pk, coins, ct, ss = [bytes.fromhex(v[k + '_hex']) for k in
                              ('seed', 'public_key', 'coins', 'ciphertext', 'shared_secret')]
    assert v['uri'] == URI
    assert (len(pk), len(ct), len(ss)) == (1216, 1120, 32)
    assert public_key(seed) == pk
    assert encapsulate(pk, coins) == (ct, ss)
    xml = (VECTORS / v['file']).read_bytes()
    assert read_ciphertext(xml) == ct
    assert decapsulate(seed, ct) == ss
    assert decapsulate(seed, ct[:1088] + bytes([ct[1088] ^ 1]) + ct[1089:]) != ss
    assert decapsulate(seed, bytes([ct[0] ^ 1]) + ct[1:]) != ss
    other = next(row for row in CASES if row != v)
    assert decapsulate(bytes.fromhex(other['seed_hex']), ct) != ss
    for malformed in (ct[:-1], ct + b'\0', ct[:1088] + bytes(32)):
        with pytest.raises(ValueError):
            decapsulate(seed, malformed)
    with pytest.raises(ValueError):
        encapsulate(pk[:-1], coins)
    with pytest.raises(ValueError):
        encapsulate(pk, coins[:-1])


@pytest.mark.parametrize('v', CASES, ids=lambda v: v['id'])
def test_xwing_xml_binding(v):
    xml = (VECTORS / v['file']).read_bytes()
    ct = bytes.fromhex(v['ciphertext_hex'])
    encoded = b64(ct).encode()
    assert read_ciphertext(xml.replace(encoded, encoded[:64] + b'\r\n ' + encoded[64:])) == ct
    for bad in (xml.replace(b'#x-wing', b'#ml-kem-768'), xml.replace(encoded, b'!!!')):
        with pytest.raises(ValueError):
            read_ciphertext(bad)
    root = etree.fromstring(xml)
    root.append(etree.fromstring(etree.tostring(root[1])))
    with pytest.raises(ValueError):
        read_ciphertext(etree.tostring(root))
