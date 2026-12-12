"""Cross-test the pinned libxmlsec direct ML-KEM-768 XML Encryption profile."""
import base64
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree

from xmlsec_vectors.santuario_interop import (
    DS, MORE26, ROOT, XENC, XENC11, check_algorithm, child, ciphertext, tag, test_key,
)

KEM = MORE26 + "ml-kem-768"
GCM = XENC11 + "aes256-gcm"
PLAINTEXT = b"<Interop>libxmlsec-python-direct-ml-kem-768</Interop>"


def template(kem=KEM):
    root = etree.Element(tag(XENC, "EncryptedData"), nsmap={"xenc": XENC, "ds": DS})
    etree.SubElement(root, tag(XENC, "EncryptionMethod"), Algorithm=GCM)
    key = etree.SubElement(etree.SubElement(root, tag(DS, "KeyInfo")), tag(XENC, "EncryptedKey"))
    etree.SubElement(key, tag(XENC, "EncryptionMethod"), Algorithm=kem)
    etree.SubElement(etree.SubElement(key, tag(DS, "KeyInfo")), tag(DS, "KeyName")).text = "recipient"
    for node in (key, root):
        etree.SubElement(etree.SubElement(node, tag(XENC, "CipherData")), tag(XENC, "CipherValue"))
    return root


def key_node(root):
    return child(child(root, DS, "KeyInfo"), XENC, "EncryptedKey")


def write_xml(root, path):
    etree.ElementTree(root).write(str(path), encoding="UTF-8", xml_declaration=True)


def set_value(node, value):
    child(child(node, XENC, "CipherData"), XENC, "CipherValue").text = base64.b64encode(value).decode()


def save_private(key, path):
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: python -m scripts.check_libxmlsec_mlkem XMLSEC1 NEW_OUTPUT_DIRECTORY")
    xmlsec, out = (Path(arg).resolve() for arg in sys.argv[1:])
    out.mkdir(mode=0o700)
    recipient = test_key()
    save_private(recipient, out / "recipient.pem")
    save_private(MLKEM768PrivateKey.generate(), out / "wrong.pem")
    (out / "public.pem").write_bytes(recipient.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (out / "plaintext.xml").write_bytes(PLAINTEXT)
    write_xml(template(), out / "template.xml")

    def run(*args, reject=False):
        proc = subprocess.run([str(xmlsec), *args], cwd=out, capture_output=True, text=True, timeout=30)
        if not reject:
            proc.check_returncode()
        elif proc.returncode <= 0:
            raise AssertionError(f"expected a clean rejection, got {proc.returncode}: {args}")
        return proc

    def decrypt(source, *, key="recipient.pem", output="decrypted.xml", reject=False):
        return run("decrypt", "--verbose", "--pkcs8-pem:recipient", key,
                   "--enabled-cipher-reference-uris", "empty",
                   "--enabled-key-data", "key-name,enc-key", "--output", output, source, reject=reject)

    print(run("--version").stdout.strip())
    run("encrypt", "--pubkey-pem:recipient", "public.pem", "--enabled-key-data",
        "key-name,enc-key", "--binary-data", "plaintext.xml", "--output", "native.xml", "template.xml")
    native = etree.parse(str(out / "native.xml")).getroot()
    enc_key = key_node(native)
    check_algorithm(child(enc_key, XENC, "EncryptionMethod"), KEM)
    check_algorithm(child(native, XENC, "EncryptionMethod"), GCM)
    kem_ct = ciphertext(enc_key)
    content = ciphertext(native)
    assert len(kem_ct) == 1088
    assert len(content) == 12 + len(PLAINTEXT) + 16
    assert AESGCM(recipient.decapsulate(kem_ct)).decrypt(content[:12], content[12:], None) == PLAINTEXT
    decrypt("native.xml", output="native-decrypted.xml")
    assert (out / "native-decrypted.xml").read_bytes() == PLAINTEXT
    print("PASS libxmlsec -> Python: exact plaintext; native self-control also passed")

    direct = template()
    ss, ct = recipient.public_key().encapsulate()
    nonce = os.urandom(12)
    body = nonce + AESGCM(ss).encrypt(nonce, PLAINTEXT, None)
    set_value(key_node(direct), ct)
    set_value(direct, body)
    write_xml(direct, out / "python.xml")
    decrypt("python.xml")
    assert (out / "decrypted.xml").read_bytes() == PLAINTEXT
    print("PASS Python -> libxmlsec: exact plaintext")

    decrypt("python.xml", key="wrong.pem", output="rejected.xml", reject=True)
    for name, node, orig in (("encapsulation", key_node(direct), ct), ("gcm-tag", direct, body)):
        set_value(node, orig[:-1] + bytes([orig[-1] ^ 1]))
        write_xml(direct, out / f"tampered-{name}.xml")
        decrypt(f"tampered-{name}.xml", output="rejected.xml", reject=True)
        set_value(node, orig)
    assert not (out / "rejected.xml").exists()
    print("PASS rejected wrong recipient and modified encapsulation/tag without writing output")

    # Same named recipient and declared ML-KEM parameter set, but a different XML profile.
    # The original Java result lacks CLI KeyName; repeat with only that routing hint,
    # not a rewrite of EncryptionMethod or any encrypted bytes.
    java_file = ROOT / "vectors/santuario/ml-kem-768.xml"
    java = etree.parse(str(java_file)).getroot()
    hint = etree.Element(tag(DS, "KeyInfo"))
    etree.SubElement(hint, tag(DS, "KeyName")).text = "recipient"
    key_node(java).insert(1, hint)
    write_xml(java, out / "java-with-keyname.xml")
    for filename in (str(java_file), "java-with-keyname.xml"):
        result = decrypt(filename, output="java-rejected.xml", reject=True)
        if "generic-hybrid" not in result.stderr:
            raise AssertionError(f"expected Generic Hybrid Cipher dispatch rejection: {result.stderr}")
    assert not (out / "java-rejected.xml").exists()
    print("CONFIRMED profile mismatch: libxmlsec rejects Santuario Generic Hybrid Cipher")
    (out / "santuario-rejection.log").write_text(result.stderr)


if __name__ == "__main__":
    main()
