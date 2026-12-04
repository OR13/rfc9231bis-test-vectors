"""Generate public, synthetic enveloped XML fixtures for cross-stack audits.

Not a SAML profile or production signing implementation. Existing corpus keys
are reused only because they are already public test material.
"""
import argparse
import base64
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from Crypto.PublicKey import MLDSA, SLHDSA
from Crypto.Signature import mldsa, slhdsa
from lxml import etree
from signxml import XMLSigner, XMLVerifier, SignatureConfiguration

from xmlsec_vectors.common import ROOT, DS, C14N


def prepare(out):
    out.mkdir(parents=True, exist_ok=False)
    control = json.loads((ROOT / 'vectors/harness-controls.json').read_text())['controls'][0]['primitive']
    key = serialization.load_pem_private_key(control['private_key_pem'].encode(), None)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'PUBLIC INTEROP TEST ONLY')])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2036, 1, 1, tzinfo=timezone.utc)).sign(key, hashes.SHA256()))
    (out / 'control.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (out / 'control-private.pem').write_text(control['private_key_pem'])
    (out / 'control-public.pem').write_text(control['public_key_pem'])
    root = etree.fromstring(b'<Envelope ID="fixture"><Payload>PUBLIC interop fixture</Payload></Envelope>')
    signed = XMLSigner(c14n_algorithm=C14N).sign(root, key=control['private_key_pem'], reference_uri='#fixture')
    signature = signed.find('{' + DS + '}Signature')
    signature.remove(signature.find('{' + DS + '}KeyInfo'))
    XMLVerifier().verify(signed, x509_cert=cert, expect_config=SignatureConfiguration(require_x509=True))
    rows = []
    def write_case(case_id, doc, pem, uri, context=''):
        (out / (case_id + '.xml')).write_bytes(etree.tostring(doc))
        (out / (case_id + '.pem')).write_text(pem)
        bad = deepcopy(doc)
        bad.find('Payload').text = 'TAMPERED'
        (out / (case_id + '-tampered.xml')).write_bytes(etree.tostring(bad))
        rows.append(dict(id=case_id, uri=uri, context=context))
    write_case('rsa-control', signed, control['public_key_pem'], control['uri'])
    primitives = json.loads((ROOT / 'vectors/primitives.json').read_text())['vectors']
    for primitive in primitives:
        if primitive['kind'] != 'pqsig':
            continue
        doc = deepcopy(signed)
        si = doc.find('.//{' + DS + '}SignedInfo')
        method = si.find('{' + DS + '}SignatureMethod')
        method.set('Algorithm', primitive['uri'])
        context = bytes.fromhex(primitive['context_hex'])
        if context:
            etree.SubElement(method, '{http://www.w3.org/2026/08/xmldsig-more#}SignatureContext').text = base64.b64encode(context).decode()
        mod, scheme = (MLDSA, mldsa) if primitive['algorithm'].startswith('ml-dsa') else (SLHDSA, slhdsa)
        data = etree.tostring(si, method='c14n', exclusive=True)
        value = scheme.new(mod.import_key(primitive['private_key_pem']), context=context, deterministic=True).sign(data)
        scheme.new(mod.import_key(primitive['public_key_pem']), context=context).verify(data, value)
        doc.find('.//{' + DS + '}SignatureValue').text = base64.b64encode(value).decode()
        write_case(primitive['id'], doc, primitive['public_key_pem'], primitive['uri'], context.hex())
    (out / 'manifest.json').write_text(json.dumps(rows, indent=2) + '\n')
    print(f'{len(rows)} fixtures written to {out}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output', type=Path)
    prepare(parser.parse_args().output)
