"""Generate fresh synthetic Python-to-Santuario XML Encryption fixtures."""
import base64
import os
import sys
from pathlib import Path
from xml.etree import ElementTree as ET
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

dir = Path(sys.argv[1])
pub = serialization.load_der_public_key((dir / "recipient.der").read_bytes())
assert isinstance(pub, MLKEM768PublicKey)
secret, encapsulation = pub.encapsulate()
assert len(encapsulation) == 1088
salt, info = b"santuario-test-salt", b"xmlenc-interop-v1"
kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)
cek = AESGCM.generate_key(bit_length=256)
wrapped = aes_key_wrap(kek, cek)
nonce = os.urandom(12)
data = nonce + AESGCM(cek).encrypt(nonce, b"<Interop>python-to-santuario-ml-kem-768</Interop>", None)

x = "http://www.w3.org/2001/04/xmlenc#"
x11 = "http://www.w3.org/2009/xmlenc11#"
ds = "http://www.w3.org/2000/09/xmldsig#"
ghc = "http://www.w3.org/2010/xmlsec-ghc#"
kdf = "http://www.w3.org/2021/04/xmldsig-more#"
for prefix, ns in {"xenc":x,"xenc11":x11,"ds":ds,"ghc":ghc,"kdf":kdf}.items():
    ET.register_namespace(prefix, ns)

def add(p, ns, name, uri=None, text=None):
    n = ET.SubElement(p, f"{{{ns}}}{name}", {"Algorithm": uri} if uri else {})
    n.text = text
    return n

def encoded(value):
    return base64.b64encode(value).decode("ascii")

def value(p, payload):
    return add(add(p, x, "CipherData"), x, "CipherValue", text=encoded(payload))

root = ET.Element(f"{{{x}}}EncryptedData", {"Type":x+"Element"})
add(root, x, "EncryptionMethod", x11+"aes256-gcm")
key = add(add(root, ds, "KeyInfo"), x, "EncryptedKey")
hyb = add(add(key, x, "EncryptionMethod", ghc+"generic-hybrid"), ghc, "GenericHybridCipherMethod")
kem = add(hyb, ghc, "KeyEncapsulationMethod", "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768")
params = add(add(kem, x11, "KeyDerivationMethod", kdf+"hkdf"), kdf, "HKDFParams")
add(params, kdf, "PRF", "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")
add(params, kdf, "Salt", text=encoded(salt))
add(params, kdf, "Info", text=encoded(info))
add(params, kdf, "KeyLength", text="32")
add(kem, ghc, "KeyLen", text="32")
add(hyb, ghc, "DataEncapsulationMethod", x+"kw-aes256")
ek_val = value(key, encapsulation + wrapped)
ct_val = value(root, data)

def save(name):
    ET.ElementTree(root).write(dir / (name + ".xml"), encoding="utf-8", xml_declaration=True)

def flip(value, index):
    changed = bytearray(value)
    changed[index] ^= 1
    return encoded(changed)

save("valid")
ek_val.text = flip(encapsulation + wrapped, 0)
save("tampered-encapsulation")
ek_val.text = flip(encapsulation + wrapped, -1)
save("tampered-wrap")
ek_val.text = encoded(encapsulation + wrapped)
ct_val.text = flip(data, -1)
save("tampered-tag")
