"""Public X-Wing test vectors only. Deterministic coins and pinned ML-KEM hooks."""
from hashlib import shake_256, sha3_256

from Crypto.PublicKey import MLKEM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from lxml import etree

from .common import M26
from .santuario_interop import XENC, check_algorithm, child, ciphertext, tag

URI = M26 + 'x-wing'
LABEL = bytes.fromhex('5c2e2f2f5e5c')


def expand(seed):
    if len(seed) != 32:
        raise ValueError('expected 32-byte X-Wing seed')
    material = shake_256(seed).digest(96)
    return (MLKEM.construct(param_set=MLKEM.ML_KEM_768, seed=material[:64]),
            X25519PrivateKey.from_private_bytes(material[64:]))


def public_key(seed):
    kem, dh = expand(seed)
    return kem.ek + dh.public_key().public_bytes_raw()


def encapsulate(pk, coins):
    if len(pk) != 1216 or len(coins) != 64:
        raise ValueError('incorrect X-Wing key or coins length')
    kem = MLKEM.construct(param_set=MLKEM.ML_KEM_768, ek=pk[:1184])
    ss_m, ct_m = kem._encaps(coins[:32])
    ephemeral = X25519PrivateKey.from_private_bytes(coins[32:])
    ct_x = ephemeral.public_key().public_bytes_raw()
    ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(pk[1184:]))
    return ct_m + ct_x, sha3_256(ss_m + ss_x + ct_x + pk[1184:] + LABEL).digest()


def decapsulate(seed, ct):
    if len(ct) != 1120:
        raise ValueError('expected 1120-byte X-Wing ciphertext')
    kem, dh = expand(seed)
    ss_m = kem._decaps(ct[:1088])
    ss_x = dh.exchange(X25519PublicKey.from_public_bytes(ct[1088:]))
    pk_x = dh.public_key().public_bytes_raw()
    return sha3_256(ss_m + ss_x + ct[1088:] + pk_x + LABEL).digest()


def read_ciphertext(xml):
    root = etree.fromstring(xml, etree.XMLParser(resolve_entities=False, no_network=True))
    if root.getroottree().docinfo.doctype or root.tag != tag(XENC, 'EncryptedKey') or len(root) != 2:
        raise ValueError('expected a standalone EncryptedKey')
    check_algorithm(child(root, XENC, 'EncryptionMethod'), URI)
    return ciphertext(root)
