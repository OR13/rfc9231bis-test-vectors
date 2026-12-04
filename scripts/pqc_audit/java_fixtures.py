"""Prepare original corpus fixtures or independently verify Java reverse XML."""
import argparse
import json
from pathlib import Path
from lxml import etree
from xmlsec_vectors.common import ROOT
from xmlsec_vectors.native_xml import named_document, public_pem, private_pem, pycryptodome_verify


def cases():
    primitives = {v['id']: v for v in json.loads((ROOT/'vectors/primitives.json').read_text())['vectors']}
    control = json.loads((ROOT/'vectors/harness-controls.json').read_text())['controls'][0]
    yield control['fixture'], control['primitive']
    for fixture in json.loads((ROOT/'vectors/extended-xml-signatures.json').read_text())['vectors']:
        if fixture['primitive_id'].startswith('ml-dsa-'):
            yield fixture, primitives[fixture['primitive_id']]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['prepare','verify'])
    parser.add_argument('directory',type=Path)
    args = parser.parse_args()
    if args.mode == 'prepare':
        args.directory.mkdir(parents=True,exist_ok=False)
        rows=[]
        for fixture, primitive in cases():
            pid=primitive['id']
            (args.directory/(pid+'.xml')).write_bytes(etree.tostring(named_document(fixture)))
            (args.directory/(pid+'-public.pem')).write_text(public_pem(primitive))
            (args.directory/(pid+'-private.pem')).write_text(private_pem(primitive))
            algorithm=primitive['algorithm'].upper() if primitive['kind']=='pqsig' else 'RSA'
            rows.append('\t'.join((pid,algorithm,'context' if fixture['application_context_hex'] else 'absent')))
        (args.directory/'cases.tsv').write_text('\n'.join(rows)+'\n')
    else:
        for fixture, primitive in cases():
            if fixture['application_context_hex']: continue
            path=args.directory/(primitive['id']+'-reverse.xml')
            primitive = dict(primitive, public_key_pem=(args.directory/(primitive['id']+'-reverse-public.pem')).read_text())
            pycryptodome_verify(etree.parse(str(path)).getroot(), fixture, primitive)
            print('PASS independent reverse verification:',primitive['id'])


if __name__=='__main__': main()
