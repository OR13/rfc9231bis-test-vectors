"""Draft -12 §5.3 receive-only compatibility probes on real signed XML."""
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from lxml import etree
import pytest
from signxml import XMLVerifier, SignatureConfiguration
from signxml.exceptions import InvalidInput
import xmlsec

from xmlsec_vectors.common import ROOT, DS, C14N, M01, M07, DRAFT_SOURCE, b64, un64

W3 = 'http://www.w3.org/'
C11 = W3 + '2006/12/xml-c14n11'
ALIASES = {
    W3 + '2006/12/xmlc12n11#': C11,
    W3 + '2006/12/xmlc14n11#': C11,
    W3 + '2006/12/xmlc14n11#WithComments': C11 + '#WithComments',
    M07 + 'rsa-sha224': M01 + 'rsa-sha224',
    W3 + '2001/06/xml-exc-c14n#WithComments': C14N + 'WithComments',
    **{W3 + 'TR/2001/' + month + '/xml-exc-c14n#' + suffix: C14N + suffix
       for month in ('06', '10') for suffix in ('', 'WithComments')},
}
XML = json.loads((ROOT / 'vectors/xml-signatures.json').read_text())['vectors']
KEY = serialization.load_pem_private_key((ROOT / 'vectors/rsa-private.pem').read_bytes(), None)
NS = '{' + DS + '}'


def verify_native(root):
    xmlsec.tree.add_ids(root, ['Id'])
    ctx = xmlsec.SignatureContext()
    ctx.key = xmlsec.Key.from_memory((ROOT / 'vectors/rsa-public.pem').read_bytes(), xmlsec.KeyFormat.PEM)
    ctx.verify(root.find(NS + 'Signature'))


@pytest.mark.parametrize('alias,correct', ALIASES.items(), ids=list(ALIASES))
def test_signed_legacy_identifier(alias, correct):
    index = DRAFT_SOURCE.read_text().split('\n5.2.  Index by URI\n')[1].split('\n5.3.')[0]
    assert alias.removeprefix(W3) in index.split()
    rsa = correct == M01 + 'rsa-sha224'
    method = 'SignatureMethod' if rsa else 'CanonicalizationMethod'
    c14n = C14N if rsa else correct
    algorithm = correct if rsa else M01 + 'rsa-sha256'
    control = next(v for v in XML if v['uri'] == algorithm and v['canonicalization_uri'] == c14n)
    root = etree.parse(str(ROOT / 'vectors' / control['file'])).getroot()
    config = SignatureConfiguration(require_x509=False)
    XMLVerifier().verify(root, expect_config=config)
    verify_native(root)

    # Only change the method under test. Leave the reference transform intact.
    si = root.find('.//' + NS + 'SignedInfo')
    si.find(NS + method).set('Algorithm', alias)
    # These simple controls have no xml:base or other C14N 1.0/1.1 differences.
    message = etree.tostring(si, method='c14n', exclusive=c14n.startswith(C14N),
                             with_comments=c14n.endswith('WithComments'))
    digest = hashes.SHA224() if rsa else hashes.SHA256()
    value = root.find('.//' + NS + 'SignatureValue')
    with pytest.raises(InvalidSignature):
        KEY.public_key().verify(un64(value.text), message, padding.PKCS1v15(), digest)
    signature = KEY.sign(message, padding.PKCS1v15(), digest)
    value.text = b64(signature)
    KEY.public_key().verify(signature, message, padding.PKCS1v15(), digest)

    # Observed library gaps. Revisit these assertions when support lands.
    with pytest.raises(InvalidInput, match='Unrecognized'):
        XMLVerifier().verify(root, expect_config=config)
    with pytest.raises(xmlsec.Error):
        verify_native(root)
