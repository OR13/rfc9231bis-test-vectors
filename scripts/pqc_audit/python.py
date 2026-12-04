"""Audit installed Python XML stacks without registering custom algorithms."""
import argparse
import base64
import hashlib
from copy import deepcopy
from datetime import datetime, timezone
from importlib.metadata import version
import json
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.x509.oid import NameOID
from lxml import etree
import signxml
import xmlsec
from xmlsec_vectors.common import ROOT, DS, C14N
from Crypto.PublicKey import MLDSA
from Crypto.Signature import mldsa


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('fixtures',type=Path); args=parser.parse_args()
    cases=json.loads((args.fixtures/'manifest.json').read_text())
    primitives={v['id']:v for v in json.loads((ROOT/'vectors/primitives.json').read_text())['vectors']}
    registered={getattr(xmlsec.Transform,n).href for n in dir(xmlsec.Transform) if hasattr(getattr(xmlsec.Transform,n),'href')}
    results=[]
    for case in cases:
        root=etree.parse(str(args.fixtures/(case['id']+'.xml'))).getroot()
        for stack in ('signxml','python-xmlsec'):
            row=dict(case,library=stack)
            if stack=='python-xmlsec':
                if case['uri'] not in registered:
                    results.append(dict(row,result='unsupported',diagnostic='URI absent from bound libxmlsec Transform registry')); continue
                def verify(doc):
                    xmlsec.tree.add_ids(doc,['ID'])
                    ctx=xmlsec.SignatureContext()
                    ctx.key=xmlsec.Key.from_memory((args.fixtures/(case['id']+'.pem')).read_bytes(),xmlsec.KeyFormat.PEM)
                    ctx.verify(doc.find('{'+DS+'}Signature'))
            else:
                try: method=signxml.SignatureMethod(case['uri'])
                except ValueError:
                    results.append(dict(row,result='unsupported',diagnostic='URI absent from SignXML SignatureMethod enum')); continue
                pem=(args.fixtures/'control-private.pem').read_text() if case['id']=='rsa-control' else primitives[case['id']]['private_key_pem']
                key=serialization.load_pem_private_key(pem.encode(),None)
                name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'PUBLIC TEST')])
                cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(1).not_valid_before(datetime(2026,1,1,tzinfo=timezone.utc))
                    .not_valid_after(datetime(2036,1,1,tzinfo=timezone.utc)).sign(key, hashes.SHA256() if case['id']=='rsa-control' else None))
                options=dict(signature_methods=frozenset([method]))
                if 'signature_context' in signxml.SignatureConfiguration.__dataclass_fields__:
                    options['signature_context']=bytes.fromhex(case['context'])
                def verify(doc):
                    result=signxml.XMLVerifier().verify(doc,x509_cert=cert,expect_config=signxml.SignatureConfiguration(**options))
                    if result.signed_xml.find('Payload').text!='PUBLIC interop fixture': raise AssertionError('wrong verified payload')
            try:
                verify(deepcopy(root))
                bad=deepcopy(root);bad.find('Payload').text='tampered'
                try: verify(bad)
                except Exception: pass
                else: raise AssertionError('accepted tampering')
                row.update(result='verified',tampered_payload_rejected=True)
                if stack=='signxml' and case['id'].startswith('ml-dsa-'):
                    # Independently check reverse canonicalization, reference digest,
                    # and primitive signature. This checks only this fixed profile.
                    unsigned=deepcopy(root);unsigned.remove(unsigned.find('{'+DS+'}Signature'))
                    reverse=signxml.XMLSigner(signature_algorithm=method,c14n_algorithm=C14N,
                        signature_context=bytes.fromhex(case['context'])).sign(unsigned,key=pem,cert=cert.public_bytes(serialization.Encoding.PEM),reference_uri='#fixture')
                    verify(deepcopy(reverse))
                    signature=reverse.find('{'+DS+'}Signature');si=signature.find('{'+DS+'}SignedInfo')
                    refs=si.findall('{'+DS+'}Reference');assert len(refs)==1 and refs[0].get('URI')=='#fixture'
                    transforms=[t.get('Algorithm') for t in refs[0].find('{'+DS+'}Transforms')]
                    assert transforms==[DS+'enveloped-signature',C14N]
                    assert refs[0].find('{'+DS+'}DigestMethod').get('Algorithm')=='http://www.w3.org/2001/04/xmlenc#sha256'
                    payload=deepcopy(reverse);payload.remove(payload.find('{'+DS+'}Signature'))
                    assert hashlib.sha256(etree.tostring(payload,method='c14n',exclusive=True)).digest()==base64.b64decode(refs[0].find('{'+DS+'}DigestValue').text)
                    mldsa.new(MLDSA.import_key(primitives[case['id']]['public_key_pem']),context=bytes.fromhex(case['context'])).verify(
                        etree.tostring(si,method='c14n',exclusive=True),base64.b64decode(signature.find('{'+DS+'}SignatureValue').text))
                    row['reverse']='SignXML signs; independent reference digest and PyCryptodome signature verified'
            except Exception as exc: row.update(result='verification-failed',diagnostic=f'{type(exc).__name__}: {exc}')
            results.append(row)
    controls=[r for r in results if r['id']=='rsa-control']
    assert len(controls)==2 and all(r['result']=='verified' for r in controls),controls
    print(json.dumps(dict(signxml=version('signxml'),xmlsec=version('xmlsec'),libxmlsec=xmlsec.get_libxmlsec_version(),
        scope='Forward XML verification and altered-payload rejection; supported SignXML ML-DSA also signs with independent reverse verification',results=results),indent=2))


if __name__=='__main__':main()
