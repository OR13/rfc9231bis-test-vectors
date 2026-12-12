# Santuario ML-KEM-768 XML Encryption cross-test

The stored fixture below preserves the earlier PR-build provenance. PR #652
merged December 10, 2026. Fresh runs now use the merged-main commit in
[`references/pqc-audit/santuario.json`](../references/pqc-audit/santuario.json);
see [the current live report](pqc-exchanges.md) for all three parameter sets.

This tests one ML-KEM-768 XML Encryption profile in both directions, not a
general decryptor, a check of every URI, or evidence of a released Santuario
implementation. The stored fixture is Java → Python.

- Producer: [Apache Santuario PR #652](https://github.com/apache/santuario-xml-security-java/pull/652),
  pinned to `b1088723714ba8166d4d2002a6ecf14e5dd13de6`, DOM `XMLCipher`, Java 21,
  with the PR's Maven `bouncycastle` profile (BC 1.85).
- Consumer: Python `cryptography` (OpenSSL backend), using the **existing** public
  corpus ML-KEM-768 test seed. The producer only receives its public key in DER.
- Profile: [Eastlake -11 §3.6.9](https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-11#section-3.6.9)
  ML-KEM-768 URI, [Generic Hybrid Cipher](https://www.w3.org/TR/xmlsec-generic-hybrid/),
  HKDF-HMAC-SHA-256 with explicit synthetic salt/info, AES-256 Key Wrap, and
  XML Encryption 1.1 AES-256-GCM. The inline wrapped-key value contains the
  1,088-byte ML-KEM ciphertext followed by the 40-byte AES-wrapped content key.
  The Python side parses the serialized XML, decapsulates, derives the wrapping
  key, unwraps, authenticates and checks the exact plaintext.

## Verify the checked-in Java-produced fixture

```sh
uv run --locked pytest -q tests/test_santuario_interop.py
```

This also checks rejection of a wrong recipient, a modified wrapped key, a
modified content authentication tag, a wrong KEM URI and a DOCTYPE. Nothing
calls back into Santuario while verifying the fixture.

## Generate and verify a fresh fixture

With Git, uv, a Java **JDK** 21 or newer, and Maven installed:

```sh
scripts/santuario/run.sh /tmp/santuario-mlkem-interop
```

Choose a new output directory. The launcher fetches the current pinned main revision into
that directory, copies in both synthetic interop tests, runs them,
and passes the Java-emitted XML to the independent consumer. In the reverse
direction Santuario generates a fresh key pair, hands only the public key to
Python, and checks the exact decrypted bytes. It rejects the wrong recipient
and changes to the encapsulation, wrapped key and GCM tag.
Set `SANTUARIO_SOURCE` to an existing local Git clone containing the pinned
commit for an offline source fetch. The CEK, KEM
encapsulation and GCM IV are randomized; regeneration should pass but is
not expected to match the checked-in ciphertext byte for byte. The corpus
keys and XML are public, synthetic test material; do not use them for secrets.

The checked-in fixture was generated with Temurin 21.0.11, Maven 3.9.14,
Santuario PR #652 and BC 1.85, and verified with cryptography 50.0.2
(OpenSSL 4.0.3). Fixture SHA-256: `b264ded5f0ad824b71979f59aac2cc84ebbbb867228c14b05d9fb0c378259174`.
