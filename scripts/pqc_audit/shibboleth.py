"""Stock XML-Security-C checksig audit with an explicit RSA dispatch probe."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from lxml import etree
from xmlsec_vectors.common import DS


def main():
    parser=argparse.ArgumentParser();parser.add_argument('binary',type=Path);parser.add_argument('fixtures',type=Path)
    args=parser.parse_args();binary=args.binary.resolve()
    rows=json.loads((args.fixtures/'manifest.json').read_text())
    cert=''.join((args.fixtures/'control.crt').read_text().splitlines()[1:-1])
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'input.xml'
        def run(case_id,tampered=False):
            root=etree.parse(str(args.fixtures/(case_id+'.xml'))).getroot()
            sig=root.find('{'+DS+'}Signature')
            info=etree.SubElement(sig,'{'+DS+'}KeyInfo')
            data=etree.SubElement(info,'{'+DS+'}X509Data')
            etree.SubElement(data,'{'+DS+'}X509Certificate').text=cert
            if tampered:root.find('Payload').text='tampered'
            path.write_bytes(etree.tostring(root))
            return subprocess.run([str(binary),'--id','ID',str(path)],capture_output=True,text=True,timeout=30)
        positive=run('rsa-control');assert positive.returncode==0,positive.stdout+positive.stderr
        negative=run('rsa-control',True);assert negative.returncode>0
        for row in rows:
            result=run(row['id'])
            row['result']='verified' if result.returncode==0 else 'rejected'
            if result.returncode:
                row['diagnostic']=(result.stdout+result.stderr).replace(str(path),'<fixture>').strip()
                if 'algorithm' in row['diagnostic'].lower() and ('unknown' in row['diagnostic'].lower() or 'not found' in row['diagnostic'].lower()):row['result']='unsupported'
    print(json.dumps(dict(library='XML-Security-C 3.0.0',scope='XML verification control; PQ URI dispatch with RSA certificate added to unsigned KeyInfo, not PQ-key verification',classical_tampering_rejected=True,results=rows),indent=2))


if __name__=='__main__':main()
