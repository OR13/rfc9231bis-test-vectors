"""Independent consumer of one pinned Santuario DOM synthetic encryption profile.

This is intentionally not a generic XML decryption implementation.
"""
import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM1024PrivateKey
from Crypto.PublicKey import MLKEM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from lxml import etree

XENC = "http://www.w3.org/2001/04/xmlenc#"
XENC11 = "http://www.w3.org/2009/xmlenc11#"
DS = "http://www.w3.org/2000/09/xmldsig#"
GHC = "http://www.w3.org/2010/xmlsec-ghc#"
MORE21 = "http://www.w3.org/2021/04/xmldsig-more#"
MORE26 = "http://www.w3.org/2026/08/xmldsig-more#"
HMAC_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"
PLAINTEXT = b"<Interop>santuario-to-python-ml-kem-768</Interop>"
ROOT = Path(__file__).resolve().parents[1]
KEM_BYTES = 1088
WRAPPED_KEY_BYTES = 40


def test_key() -> MLKEM768PrivateKey:
    corpus = json.loads((ROOT / "vectors/primitives.json").read_text())
    case = next(v for v in corpus["vectors"] if v["id"] == "ml-kem-768")
    if corpus.get("test_only") is not True:
        raise ValueError("fixture key must be test-only")
    key = MLKEM768PrivateKey.from_seed_bytes(bytes.fromhex(case["seed_hex"]))
    if key.public_key().public_bytes_raw() != bytes.fromhex(case["public_key_hex"]):
        raise ValueError("fixture public key does not match seed")
    return key


def tag(namespace: str, name: str) -> str:
    return f"{{{namespace}}}{name}"


def child(parent, namespace: str, name: str):
    matches = parent.findall(tag(namespace, name))
    if len(matches) != 1:
        raise ValueError(f"expected one {name}")
    return matches[0]


def check_algorithm(element, uri: str) -> None:
    if element.get("Algorithm") != uri:
        raise ValueError(f"unexpected algorithm in {etree.QName(element).localname}")


def leaf_text(node) -> str:
    if len(node) or node.text is None:
        raise ValueError("expected element text")
    return node.text


def decode(node) -> bytes:
    return base64.b64decode("".join(leaf_text(node).split()), validate=True)


def ciphertext(node) -> bytes:
    data = child(node, XENC, "CipherData")
    if len(data) != 1:
        raise ValueError("only inline CipherValue is supported")
    return decode(child(data, XENC, "CipherValue"))


def decrypt_fixture(xml: bytes, key, parameter: int = 768) -> bytes:
    kem_bytes = {512:768,768:1088,1024:1568}[parameter]
    if isinstance(key, MLKEM.MLKEMKey):
        if key.param_set != getattr(MLKEM, f'ML_KEM_{parameter}') or not key.has_private():
            raise ValueError("key does not match ML-KEM parameter set")
        decapsulate = key._decaps  # Test-only pinned PyCryptodome adapter.
    else:
        key_type = {768:MLKEM768PrivateKey,1024:MLKEM1024PrivateKey}.get(parameter)
        if key_type is None or not isinstance(key, key_type):
            raise ValueError("key does not match ML-KEM parameter set")
        decapsulate = key.decapsulate
    if len(xml) > 16_384:
        raise ValueError("fixture too large")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    root = etree.fromstring(xml, parser)
    if root.getroottree().docinfo.doctype:
        raise ValueError("DOCTYPE is not part of this fixture profile")
    if root.tag != tag(XENC, "EncryptedData") or root.get("Type") != XENC + "Element":
        raise ValueError("expected a whole encrypted XML element")
    check_algorithm(child(root, XENC, "EncryptionMethod"), XENC11 + "aes256-gcm")
    encrypted_key = child(child(root, DS, "KeyInfo"), XENC, "EncryptedKey")
    method = child(encrypted_key, XENC, "EncryptionMethod")
    check_algorithm(method, GHC + "generic-hybrid")
    ghc = child(method, GHC, "GenericHybridCipherMethod")
    kem = child(ghc, GHC, "KeyEncapsulationMethod")
    check_algorithm(kem, MORE26 + f"ml-kem-{parameter}")
    check_algorithm(child(ghc, GHC, "DataEncapsulationMethod"), XENC + "kw-aes256")
    kdf = child(kem, XENC11, "KeyDerivationMethod")
    check_algorithm(kdf, MORE21 + "hkdf")
    params = child(kdf, MORE21, "HKDFParams")
    check_algorithm(child(params, MORE21, "PRF"), HMAC_SHA256)
    if (leaf_text(child(kem, GHC, "KeyLen")).strip() != "32"
            or leaf_text(child(params, MORE21, "KeyLength")).strip() != "32"):
        raise ValueError("expected a 32-byte wrapping key")
    salt = decode(child(params, MORE21, "Salt"))
    info = decode(child(params, MORE21, "Info"))
    if salt != b"santuario-test-salt" or info != b"xmlenc-interop-v1":
        raise ValueError("unexpected fixture HKDF parameters")
    combined = ciphertext(encrypted_key)
    if len(combined) != kem_bytes + WRAPPED_KEY_BYTES:
        raise ValueError("invalid ML-KEM encapsulation / AES-wrapped key length")
    content = ciphertext(root)
    if len(content) < 12 + 16:
        raise ValueError("invalid AES-GCM value length")
    secret = decapsulate(combined[:kem_bytes])
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)
    cek = aes_key_unwrap(kek, combined[kem_bytes:])
    # XML Encryption 1.1 serializes the 12-byte IV followed by ciphertext and tag.
    return AESGCM(cek).decrypt(content[:12], content[12:], None)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("public-key").add_argument("file", type=Path)
    commands.add_parser("verify").add_argument("file", type=Path)
    args = parser.parse_args()
    key = test_key()
    if args.command == "public-key":
        args.file.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    else:
        with args.file.open("rb") as fixture:
            plaintext = decrypt_fixture(fixture.read(16_385), key)
        if plaintext != PLAINTEXT:
            raise SystemExit("unexpected plaintext")
        print("PASS: Santuario ML-KEM-768 fixture decrypted independently")


if __name__ == "__main__":
    main()
