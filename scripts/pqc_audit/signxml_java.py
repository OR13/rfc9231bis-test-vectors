"""Direct native XML signature pairing: SignXML 5.4.0 <-> pinned Santuario main."""
import argparse
import base64
from copy import deepcopy
from datetime import datetime,timezone
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner,XMLVerifier,SignatureConfiguration,SignatureMethod,methods
from scripts.pqc_audit.java_fixtures import cases
from xmlsec_vectors.common import DS,C14N


def certificate(public,issuer):
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'PUBLIC PAIR TEST')])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(public).serial_number(3)
        .not_valid_before(datetime(2026,1,1,tzinfo=timezone.utc)).not_valid_after(datetime(2036,1,1,tzinfo=timezone.utc))
        .sign(issuer,hashes.SHA256()))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('mode',choices=['prepare','verify']);parser.add_argument('directory',type=Path)
    args=parser.parse_args();all_cases=list(cases())
    issuer=serialization.load_pem_private_key(all_cases[0][1]['private_key_pem'].encode(),None)
    rows=[]
    if args.mode=='prepare':args.directory.mkdir(parents=True,exist_ok=False)
    for fixture,primitive in all_cases:
        pid=primitive['id'];context=bytes.fromhex(fixture['application_context_hex'])
        pub=serialization.load_pem_public_key(primitive['public_key_pem'].encode())
        if args.mode=='prepare':
            root=etree.fromstring(b'<Envelope><Payload Id="payload">New XML signature algorithms</Payload></Envelope>')
            cert=certificate(pub,issuer)
            sig=XMLSigner(method=methods.detached,signature_algorithm=primitive['uri'],c14n_algorithm=C14N,signature_context=context).sign(
                root[0],key=primitive['private_key_pem'],cert=[cert],reference_uri='#payload')
            root.append(sig)
            (args.directory/(pid+'.xml')).write_bytes(etree.tostring(root))
            (args.directory/(pid+'-public.pem')).write_text(primitive['public_key_pem'])
            algorithm=primitive['algorithm'].upper() if primitive['kind']=='pqsig' else 'RSA'
            rows.append('\t'.join([pid,algorithm,'context' if context else 'absent']))
        elif not context:
            root=etree.parse(str(args.directory/(pid+'-reverse.xml'))).getroot()
            pub=serialization.load_pem_public_key((args.directory/(pid+'-reverse-public.pem')).read_bytes())
            cert=certificate(pub,issuer)
            config=SignatureConfiguration(signature_methods=frozenset([SignatureMethod(primitive['uri'])]),signature_context=b'')
            def verify(doc,certificate=cert):
                result=XMLVerifier().verify(doc,x509_cert=certificate,expect_config=config)
                assert result.signed_xml.tag=='Payload' and result.signed_xml.get('Id')=='payload'
                assert result.signed_xml.text=='New XML signature algorithms'
            verify(root)
            bad=deepcopy(root);bad.find('Payload').text='tampered'
            signature_bad=deepcopy(root);value=signature_bad.find('.//{'+DS+'}SignatureValue')
            raw=base64.b64decode(value.text);value.text=base64.b64encode(bytes([raw[0]^1])+raw[1:]).decode()
            wrong=certificate(serialization.load_pem_public_key(primitive['public_key_pem'].encode()),issuer)
            for doc,pinned in [(bad,cert),(signature_bad,cert),(root,wrong)]:
                try:verify(doc,pinned)
                except Exception:pass
                else:raise AssertionError('negative accepted')
            rows.append(dict(id=pid,result='bidirectional',forward='SignXML produces; Santuario verifies',reverse='Santuario produces; SignXML verifies',negatives=['payload','signature','wrong-key']))
    if args.mode=='prepare':(args.directory/'cases.tsv').write_text('\n'.join(rows)+'\n')
    else:print(json.dumps(dict(pair='SignXML 5.4.0 / pinned Santuario main',results=rows),indent=2))


if __name__=='__main__':main()
