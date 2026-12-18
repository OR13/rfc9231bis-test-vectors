"""Import Appendix C known answers from the archived CFRG draft."""
from hashlib import sha256
from pathlib import Path
import re
import sys

from lxml import etree

from xmlsec_vectors.common import ROOT, DRAFT, b64, save
from xmlsec_vectors.santuario_interop import XENC, tag
from xmlsec_vectors.xwing import URI

SOURCE = 'https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt'


def generate(path):
    data = path.read_bytes()
    if sha256(data).hexdigest() != '1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786':
        raise ValueError('unexpected draft bytes')
    text = re.sub(r'^(?:Connolly, et al\.|Internet-Draft).*$', '', data.decode(), flags=re.M)
    rows = []
    for i, match in enumerate(re.finditer(
            r'^seed\s+([a-f0-9]+)\s+sk\s+([a-f0-9]+)\s+pk\s+([a-f0-9\s]+?)'
            r'eseed\s+([a-f0-9\s]+?)ct\s+([a-f0-9\s]+?)ss\s+([a-f0-9]+)', text, re.M), 1):
        seed, sk, pk, coins, ct, ss = [bytes.fromhex(v) for v in match.groups()]
        assert seed == sk and list(map(len, (seed, pk, coins, ct, ss))) == [32,1216,64,1120,32]
        root = etree.Element(tag(XENC, 'EncryptedKey'), nsmap={'xenc': XENC})
        etree.SubElement(root, tag(XENC, 'EncryptionMethod'), Algorithm=URI)
        cipher = etree.SubElement(root, tag(XENC, 'CipherData'))
        etree.SubElement(cipher, tag(XENC, 'CipherValue')).text = b64(ct)
        name = f'x-wing-{i}'
        rows.append(dict(id=name, uri=URI, file=f'xwing/{name}.xml', seed_hex=seed.hex(),
                         public_key_hex=pk.hex(), coins_hex=coins.hex(), ciphertext_hex=ct.hex(),
                         shared_secret_hex=ss.hex()))
        (ROOT / 'vectors/xwing').mkdir(exist_ok=True)
        (ROOT / 'vectors' / rows[-1]['file']).write_bytes(etree.tostring(root, pretty_print=True))
    assert len(rows) == 3
    save('vectors/xwing.json', dict(draft=DRAFT, source=SOURCE, source_sha256=sha256(data).hexdigest(),
                                    test_only=True, vectors=rows))


if __name__ == '__main__':
    generate(Path(sys.argv[1]))
