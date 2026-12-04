"""Submit actual keys and signed XML to the released python-xmlsec binding."""
import json
import sys
from pathlib import Path
from lxml import etree
import xmlsec

directory=Path(sys.argv[1]);rows=[]
def verify(case,tampered=False):
    key=xmlsec.Key.from_memory((directory/(case+'.pem')).read_bytes(),xmlsec.KeyFormat.PEM)
    suffix='-tampered' if tampered else ''
    root=etree.parse(str(directory/(case+suffix+'.xml'))).getroot()
    xmlsec.tree.add_ids(root,['ID']);context=xmlsec.SignatureContext();context.key=key
    context.verify(xmlsec.tree.find_node(root,xmlsec.Node.SIGNATURE))
for case in ('rsa-control','ml-dsa-65-empty'):
    row=dict(id=case,library='python-xmlsec',actual_pq_key=case.startswith('ml-dsa'))
    try:verify(case)
    except xmlsec.Error as exc:
        rows.append(dict(row,result='rejected',diagnostic=f'{type(exc).__name__}: {exc}'));continue
    try:verify(case,True)
    except xmlsec.Error:pass
    else:raise AssertionError('tampering accepted')
    rows.append(dict(row,result='verified',tampered_rejected=True))
assert rows[0]['result']=='verified',rows
print(json.dumps(dict(library='python-xmlsec',version=xmlsec.__version__,results=rows),indent=2))
