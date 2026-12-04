"""Run actual-key native decryption, rejecting crashes as harness failures."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from lxml import etree

parser=argparse.ArgumentParser();parser.add_argument('kind',choices=['shibboleth','libxmlsec','xml-sec','bergshamra']);parser.add_argument('binary',type=Path);parser.add_argument('fixtures',type=Path)
args=parser.parse_args();directory=args.fixtures.resolve();binary=args.binary.resolve()
cases=json.loads((directory/'encryption-manifest.json').read_text())
def consume(case,file,key):
    with tempfile.TemporaryDirectory() as tmp:
        output=Path(tmp)/'plaintext.xml'
        command=[str(binary),str(directory/file),str(directory/key)] if args.kind=='shibboleth' else [str(binary),'decrypt','--verbose','--pkcs8-pem:recipient',str(directory/key),'--enabled-cipher-reference-uris','empty','--output',str(output),str(directory/file)]
        if args.kind=='xml-sec':command=[str(binary),'decrypt','--privkey-pem:recipient',str(directory/key),'--output',str(output),str(directory/file)]
        if args.kind=='bergshamra':command=[str(binary),'decrypt','--key-name','recipient:'+str(directory/key),'--no-cipher-reference','--output',str(output),str(directory/file)]
        result=subprocess.run(command,capture_output=True,text=True,timeout=30)
        assert result.returncode>=0,('native crash',result.returncode,result.stderr)
        if result.returncode:raise ValueError(result.stderr.strip() or result.stdout.strip())
        plaintext=result.stdout if args.kind=='shibboleth' else output.read_text()
        return etree.tostring(etree.fromstring(plaintext.encode())).decode()
rows=[]
for case in cases:
    row=dict(id=case['id'],operation='decrypt',actual_pq_key=case['id'].startswith('ml-kem'))
    try:plaintext=consume(case,case['file'],case['key'])
    except ValueError as exc:
        rows.append(dict(row,result='rejected',diagnostic=str(exc).replace(str(directory),'<fixtures>')));continue
    assert plaintext==case['plaintext'],(case['id'],plaintext)
    negatives=[(case['file'],case['wrong_key'])]
    if case.get('tampered'):negatives.append((case['tampered'],case['key']))
    for file,key in negatives:
        try:consume(case,file,key)
        except ValueError:pass
        else:raise AssertionError('negative accepted: '+case['id'])
    rows.append(dict(row,result='decrypted',wrong_key_rejected=True,tampered_rejected=bool(case.get('tampered'))))
assert any(r['id']=='rsa-gcm' and r['result']=='decrypted' for r in rows),rows
print(json.dumps(dict(library=args.kind,results=rows),indent=2))
