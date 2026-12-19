"""Direct ML-KEM-512/768/1024 exchanges: libxmlsec, Rust xml-sec and Python."""
import argparse
import json
import shutil
import os
from pathlib import Path
import subprocess

from Crypto.PublicKey import MLKEM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree
from scripts.check_libxmlsec_mlkem import key_node, set_value, write_xml, template, GCM
from xmlsec_vectors.santuario_interop import ciphertext, child, check_algorithm, XENC, MORE26

PARAMETERS = {512:768,768:1088,1024:1568}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('libxmlsec', type=Path)
    parser.add_argument('rust', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--capture', type=Path, help='Save native XML for the existing public corpus keys')
    args = parser.parse_args()
    if args.capture:
        args.capture.mkdir(exist_ok=True, parents=True)
        corpus = json.loads((Path(__file__).resolve().parents[2]/'vectors/primitives.json').read_text())
        if not corpus.get('test_only'):
            raise ValueError('expected public test keys')
        keys = {v['id']: v for v in corpus['vectors'] if v['kind'] == 'kem'}
    binaries = {'libxmlsec': args.libxmlsec.resolve(), 'rust': args.rust.resolve()}
    args.output.mkdir(parents=True, exist_ok=False)
    rows = []
    for parameter, encapsulation_bytes in PARAMETERS.items():
        out = args.output / str(parameter)
        out.mkdir()
        if args.capture:
            key = MLKEM.import_key(keys[f'ml-kem-{parameter}']['private_key_pem'])
        else:
            key = MLKEM.generate(param_set=getattr(MLKEM, f"ML_KEM_{parameter}"))
        (out / 'recipient.pem').write_text(key.export_key(format='PEM'))
        (out / 'wrong.pem').write_text(MLKEM.generate(param_set=key.param_set).export_key(format='PEM'))
        (out / 'public.pem').write_text(key.public_key().export_key(format='PEM'))
        plaintext = f'<Interop>PUBLIC native ML-KEM-{parameter} exchange</Interop>'.encode()
        (out / 'plaintext.xml').write_bytes(plaintext)
        kem_uri = MORE26 + f'ml-kem-{parameter}'
        write_xml(template(kem_uri), out / 'template.xml')

        def invoke(binary, *argv, reject=False):
            p = subprocess.run([str(binary), *map(str, argv)], cwd=out,
                               capture_output=True, text=True, timeout=30)
            assert (p.returncode > 0 if reject else p.returncode == 0), (p.returncode, p.stdout, p.stderr)

        for producer, binary in binaries.items():
            invoke(binary, 'encrypt', '--pubkey-pem:recipient', 'public.pem', '--binary-data',
                   'plaintext.xml', '--output', producer + '.xml', 'template.xml')
        secret, encapsulation = key.public_key()._encaps()  # Pinned test-only PyCryptodome hook.
        nonce = os.urandom(12)
        python = template(kem_uri)
        set_value(key_node(python), encapsulation)
        set_value(python, nonce + AESGCM(secret).encrypt(nonce, plaintext, None))
        write_xml(python, out / 'python.xml')

        for producer in ('libxmlsec', 'rust', 'python'):
            source = producer + '.xml'
            doc = etree.parse(str(out / source)).getroot()
            ek = key_node(doc)
            check_algorithm(child(ek, XENC, 'EncryptionMethod'), kem_uri)
            check_algorithm(child(doc, XENC, 'EncryptionMethod'), GCM)
            enc, content = ciphertext(ek), ciphertext(doc)
            assert len(enc) == encapsulation_bytes
            assert AESGCM(key._decaps(enc)).decrypt(content[:12], content[12:], None) == plaintext
            for consumer, binary in binaries.items():
                if producer == consumer:
                    continue
                name = f'ml-kem-{parameter}-{producer}-to-{consumer}'
                output, rejection = name + '.plaintext', name + '.rejected'
                invoke(binary, 'decrypt', '--privkey-pem:recipient', 'recipient.pem', '--output', output, source)
                assert (out / output).read_bytes() == plaintext
                invoke(binary, 'decrypt', '--privkey-pem:recipient', 'wrong.pem', '--output', rejection, source, reject=True)
                assert not (out / rejection).exists()
                for kind, node, value, altered in [
                    ('encapsulation', ek, enc, enc[:-1] + bytes([enc[-1] ^ 1])),
                    ('truncated', ek, enc, enc[:-1]),
                    ('extended', ek, enc, enc + b'\x00'),
                    ('tag', doc, content, content[:-1] + bytes([content[-1] ^ 1])),
                ]:
                    set_value(node, altered)
                    file = name + '-' + kind + '.xml'
                    write_xml(doc, out / file)
                    invoke(binary, 'decrypt', '--privkey-pem:recipient', 'recipient.pem', '--output', rejection, file, reject=True)
                    assert not (out / rejection).exists()
                    set_value(node, value)
                rows.append(dict(id=name, parameter=parameter, producer=producer, consumer=consumer,
                                 result='decrypted', independent_python_decryption=True,
                                 negative_checks=['wrong-key', 'encapsulation', 'truncated', 'extended', 'gcm-tag']))
        if args.capture:
            for producer in binaries:
                shutil.copyfile(out/(producer+'.xml'), args.capture/f'ml-kem-{parameter}-{producer}.xml')
    print(json.dumps(dict(profile='direct ML-KEM + AES-256-GCM', results=rows), indent=2))


if __name__ == '__main__':
    main()
