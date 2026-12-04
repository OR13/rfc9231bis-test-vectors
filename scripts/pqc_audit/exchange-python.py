"""Consume actual XML Encryption fixtures with the released Python binding."""
import json
import sys
from pathlib import Path
from lxml import etree
import xmlsec

directory=Path(sys.argv[1])
cases=json.loads((directory/'encryption-manifest.json').read_text())
def decrypt(case,file,key_file):
    key=xmlsec.Key.from_memory((directory/key_file).read_bytes(),xmlsec.KeyFormat.PEM)
    key.name='recipient'
    manager=xmlsec.KeysManager();manager.add_key(key)
    root=etree.parse(str(directory/file)).getroot()
    result=xmlsec.EncryptionContext(manager).decrypt(root)
    return etree.tostring(result).decode() if isinstance(result,etree._Element) else result.decode()

rows=[]
for case in cases:
    row=dict(id=case['id'],operation='decrypt',actual_pq_key=case['id'].startswith('ml-kem'))
    try: plaintext=decrypt(case,case['file'],case['key'])
    except xmlsec.Error as exc:
        rows.append(dict(row,result='rejected',diagnostic=f'{type(exc).__name__}: {exc}'));continue
    assert plaintext==case['plaintext'],(case['id'],plaintext)
    negatives=[(case['file'],case['wrong_key'])]
    if case.get('tampered'):negatives.append((case['tampered'],case['key']))
    for file,key in negatives:
        try:decrypt(case,file,key)
        except xmlsec.Error:pass
        else:raise AssertionError('negative accepted: '+case['id'])
    rows.append(dict(row,result='decrypted',wrong_key_rejected=True,tampered_rejected=bool(case.get('tampered'))))
assert any(r['id']=='rsa-gcm' and r['result']=='decrypted' for r in rows),rows
print(json.dumps(dict(library='python-xmlsec',version=xmlsec.__version__,results=rows),indent=2))
