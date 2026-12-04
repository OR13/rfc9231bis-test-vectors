import base64
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap
from lxml import etree

from xmlsec_vectors import santuario_interop as interop

FIXTURE = Path(__file__).resolve().parents[1] / "vectors/santuario/ml-kem-768.xml"


def test_santuario_xml_decrypts_independently():
    assert interop.decrypt_fixture(FIXTURE.read_bytes(), interop.test_key()) == interop.PLAINTEXT


def test_wrong_recipient_rejected_at_key_unwrap():
    wrong_key = MLKEM768PrivateKey.from_seed_bytes(bytes(64))
    with pytest.raises(InvalidUnwrap):
        interop.decrypt_fixture(FIXTURE.read_bytes(), wrong_key)


@pytest.mark.parametrize(
    "target,error",
    [("EncryptedKey", InvalidUnwrap), ("EncryptedData", InvalidTag)],
)
def test_modified_ciphertext_rejected(target, error):
    root = etree.fromstring(FIXTURE.read_bytes())
    container = root if target == "EncryptedData" else root.find(
        ".//" + interop.tag(interop.XENC, target))
    ns = {"xenc": interop.XENC}
    element = container.find("xenc:CipherData/xenc:CipherValue", ns)
    raw = bytearray(interop.decode(element))
    raw[-1] ^= 1
    element.text = base64.b64encode(raw).decode("ascii")
    with pytest.raises(error):
        interop.decrypt_fixture(etree.tostring(root), interop.test_key())


def test_unexpected_kem_identifier_rejected_before_decapsulation():
    root = etree.fromstring(FIXTURE.read_bytes())
    method = root.find(".//" + interop.tag(interop.GHC, "KeyEncapsulationMethod"))
    method.set("Algorithm", interop.MORE26 + "ml-kem-512")
    with pytest.raises(ValueError, match="unexpected algorithm"):
        interop.decrypt_fixture(etree.tostring(root), interop.test_key())


def test_fixture_consumer_rejects_doctype():
    raw = FIXTURE.read_bytes()
    root = etree.fromstring(raw)
    with pytest.raises(ValueError, match="DOCTYPE"):
        interop.decrypt_fixture(b"<!DOCTYPE EncryptedData>" + etree.tostring(root), interop.test_key())
