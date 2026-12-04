"""Native libxmlsec/OpenSSL <-> xml-sec/RustCrypto direct ML-KEM exchange."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree
from scripts.check_libxmlsec_mlkem import PLAINTEXT,key_node,set_value,write_xml,KEM,GCM
from xmlsec_vectors.santuario_interop import test_key,ciphertext,child,check_algorithm,XENC


def main():
    parser=argparse.ArgumentParser();parser.add_argument('libxmlsec',type=Path);parser.add_argument('rust',type=Path);parser.add_argument('output',type=Path)
    args=parser.parse_args();native=args.libxmlsec.resolve();rust=args.rust.resolve();out=args.output.resolve()
    subprocess.run([sys.executable,'-m','scripts.check_libxmlsec_mlkem',str(native),str(out)],check=True,capture_output=True,text=True,timeout=60)
    def invoke(binary,*argv,reject=False):
        p=subprocess.run([str(binary),*map(str,argv)],cwd=out,capture_output=True,text=True,timeout=30)
        if reject:assert p.returncode>0,(p.returncode,p.stdout,p.stderr)
        else:assert p.returncode==0,(p.returncode,p.stdout,p.stderr)
    invoke(rust,'encrypt','--pubkey-pem:recipient','public.pem','--binary-data','plaintext.xml','--output','rust.xml','template.xml')
    rows=[]
    for name,source,consumer in [('libxmlsec-to-rust','native.xml',rust),('rust-to-libxmlsec','rust.xml',native)]:
        output=name+'.plaintext'
        invoke(consumer,'decrypt','--privkey-pem:recipient','recipient.pem','--output',output,source)
        assert (out/output).read_bytes()==PLAINTEXT
        doc=etree.parse(str(out/source)).getroot();ek=key_node(doc)
        check_algorithm(child(ek,XENC,'EncryptionMethod'),KEM);check_algorithm(child(doc,XENC,'EncryptionMethod'),GCM)
        enc=ciphertext(ek);content=ciphertext(doc);assert len(enc)==1088
        assert AESGCM(test_key().decapsulate(enc)).decrypt(content[:12],content[12:],None)==PLAINTEXT
        rejection=name+'.rejected'
        invoke(consumer,'decrypt','--privkey-pem:recipient','wrong.pem','--output',rejection,source,reject=True)
        assert not (out/rejection).exists()
        for kind,node,value in [('encapsulation',ek,enc),('tag',doc,content)]:
            set_value(node,value[:-1]+bytes([value[-1]^1]));file=name+'-'+kind+'.xml';write_xml(doc,out/file)
            invoke(consumer,'decrypt','--privkey-pem:recipient','recipient.pem','--output',rejection,file,reject=True)
            assert not (out/rejection).exists()
            set_value(node,value)
        rows.append(dict(id=name,result='bidirectional',independent_python_decryption=True,negative_checks=['wrong-key','encapsulation','gcm-tag']))
    print(json.dumps(dict(profile='direct ML-KEM-768 + AES-256-GCM',results=rows),indent=2))


if __name__=='__main__':main()
