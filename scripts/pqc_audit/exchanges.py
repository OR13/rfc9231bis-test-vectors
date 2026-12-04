"""Create actual-key signing/encryption exchanges, including negative cases.

Fixed synthetic XML profiles, public test keys only. A stored Java GHC fixture
is checked independently, then fresh Python GHC and direct-KEM ciphertexts are
produced. Neither profile is silently converted into the other.
"""
import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID
from lxml import etree

from scripts.pqc_audit.prepare import prepare
from scripts.check_libxmlsec_mlkem import template, key_node, set_value, write_xml
from xmlsec_vectors.common import ROOT
from xmlsec_vectors.santuario_interop import test_key, XENC, decrypt_fixture, PLAINTEXT


def private(key):
    return key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())


def generate(out):
    prepare(out)
    primitives={v['id']:v for v in json.loads((ROOT/'vectors/primitives.json').read_text())['vectors']}
    control=serialization.load_pem_private_key((out/'control-private.pem').read_bytes(),None)
    pq=serialization.load_pem_private_key(primitives['ml-dsa-65-empty']['private_key_pem'].encode(),None)
    (out/'ml-dsa-65-private.pem').write_bytes(private(pq))
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'PUBLIC EXCHANGE TEST')])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pq.public_key()).serial_number(2)
          .not_valid_before(datetime(2026,1,1,tzinfo=timezone.utc)).not_valid_after(datetime(2036,1,1,tzinfo=timezone.utc))
          .sign(control,hashes.SHA256()))
    # The certificate pins the actual PQ public key; the fixture's classical
    # certificate signature is not an assertion of quantum-resistant PKI.
    (out/'ml-dsa-65.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    recipient=test_key()
    (out/'ml-kem-768-private.pem').write_bytes(private(recipient))
    (out/'ml-kem-768-seed.bin').write_bytes(bytes.fromhex(primitives['ml-kem-768']['seed_hex']))
    (out/'ml-kem-768-wrong.pem').write_bytes(private(MLKEM768PrivateKey.generate()))
    (out/'rsa-wrong.pem').write_bytes(private(rsa.generate_private_key(public_exponent=65537,key_size=2048)))
    rows=[]
    plaintext=b'<Interop>PUBLIC cross-stack encryption</Interop>'
    for mode in ('rsa-gcm','rsa-cbc','ml-kem-direct'):
        root=template(); root.set('Type',XENC+'Element')
        ek=key_node(root)
        cek=os.urandom(32)
        if mode.startswith('rsa'):
            ek.find('{'+XENC+'}EncryptionMethod').set('Algorithm',XENC+'rsa-oaep-mgf1p')
            wrapped=control.public_key().encrypt(cek,padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),algorithm=hashes.SHA1(),label=None))
            key_file='control-private.pem';wrong='rsa-wrong.pem'
        else:
            cek,wrapped=recipient.public_key().encapsulate()
            key_file='ml-kem-768-private.pem';wrong='ml-kem-768-wrong.pem'
        nonce=os.urandom(16 if mode=='rsa-cbc' else 12)
        if mode=='rsa-cbc':
            root.find('{'+XENC+'}EncryptionMethod').set('Algorithm',XENC+'aes256-cbc')
            # XML Encryption padding permits arbitrary padding octets and a
            # final length octet. PKCS#7 is a valid instance of that format.
            n=16-len(plaintext)%16
            encryptor=Cipher(algorithms.AES(cek),modes.CBC(nonce)).encryptor()
            content=nonce+encryptor.update(plaintext+bytes([n])*n)+encryptor.finalize()
        else:
            content=nonce+AESGCM(cek).encrypt(nonce,plaintext,None)
            assert AESGCM(cek).decrypt(content[:12],content[12:],None)==plaintext
        set_value(ek,wrapped);set_value(root,content)
        write_xml(root,out/(mode+'.xml'))
        rows.append(dict(id=mode,file=mode+'.xml',key=key_file,wrong_key=wrong,plaintext=plaintext.decode(),profile=mode))
    # First check Java -> Python, then create a fresh Python -> Java fixture.
    assert decrypt_fixture((ROOT/'vectors/santuario/ml-kem-768.xml').read_bytes(),recipient)==PLAINTEXT
    ghc_source=out/'ghc-source';ghc_source.mkdir()
    (ghc_source/'recipient.der').write_bytes(recipient.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
    subprocess.run([sys.executable,str(ROOT/'scripts/santuario/produce_reverse_fixture.py'),str(ghc_source)],check=True,timeout=30)
    ghc=(ghc_source/'valid.xml').read_bytes()
    ghc_plaintext=b'<Interop>python-to-santuario-ml-kem-768</Interop>'
    assert decrypt_fixture(ghc,recipient)==ghc_plaintext
    (out/'ml-kem-ghc.xml').write_bytes(ghc)
    rows.append(dict(id='ml-kem-ghc',file='ml-kem-ghc.xml',key='ml-kem-768-private.pem',wrong_key='ml-kem-768-wrong.pem',plaintext=ghc_plaintext.decode(),profile='ghc-hkdf-aeskw'))
    for row in rows:
        root=etree.parse(str(out/row['file'])).getroot()
        if row['id']!='rsa-cbc':
            node=root.find('{'+XENC+'}CipherData/{'+XENC+'}CipherValue')
            value=base64.b64decode(node.text);node.text=base64.b64encode(value[:-1]+bytes([value[-1]^1])).decode()
            row['tampered']=row['id']+'-tampered.xml'
            write_xml(root,out/row['tampered'])
    (out/'encryption-manifest.json').write_text(json.dumps(rows,indent=2)+'\n')
    return rows


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('output',type=Path)
    generate(parser.parse_args().output)
