"""Independent Python side of three-parameter Santuario GHC exchanges."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from Crypto.PublicKey import MLKEM
from lxml import etree
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap
from scripts.check_libxmlsec_mlkem import key_node, set_value
from xmlsec_vectors.santuario_interop import ROOT, ciphertext, decrypt_fixture


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['prepare','verify'])
    parser.add_argument('directory',type=Path)
    args=parser.parse_args();rows=[]
    for parameter in (512,768,1024):
        directory=args.directory/str(parameter)
        if args.mode=='prepare':
            directory.mkdir(parents=True,exist_ok=False)
            key=MLKEM.generate(param_set=getattr(MLKEM,f"ML_KEM_{parameter}"))
            (directory/'recipient.pem').write_text(key.export_key(format='PEM'))
            (directory/'wrong.pem').write_text(MLKEM.generate(param_set=key.param_set).export_key(format='PEM'))
            (directory/'recipient.der').write_bytes(key.public_key().export_key(format='DER'))
            subprocess.run([sys.executable,ROOT/'scripts/santuario/produce_reverse_fixture.py',directory,str(parameter)],check=True,timeout=30)
        else:
            key=MLKEM.import_key((directory/'recipient.pem').read_bytes())
            xml=(directory/'java.xml').read_bytes()
            expected=f'<Interop>java-to-python-ml-kem-{parameter}</Interop>'.encode()
            assert decrypt_fixture(xml,key,parameter)==expected
            wrong=MLKEM.import_key((directory/'wrong.pem').read_bytes())
            try:decrypt_fixture(xml,wrong,parameter)
            except (ValueError, InvalidUnwrap, InvalidTag):pass
            else:raise AssertionError('wrong key accepted')
            root=etree.fromstring(xml);ek=key_node(root)
            for node,index in [(ek,0),(ek,-1),(root,-1)]:
                original=ciphertext(node);changed=bytearray(original);changed[index]^=1;set_value(node,bytes(changed))
                try:decrypt_fixture(etree.tostring(root),key,parameter)
                except (ValueError,InvalidTag,InvalidUnwrap):pass
                else:raise AssertionError('mutation accepted')
                set_value(node,original)
            rows.append(dict(id=f'ml-kem-{parameter}',parameter=parameter,result='bidirectional',profile='ghc-hkdf-aeskw',negative_checks=['wrong-key','encapsulation','wrapped-key','gcm-tag']))
    if args.mode=='verify':print(json.dumps({'pair':'Santuario main / Python','results':rows},indent=2))


if __name__=='__main__':main()
