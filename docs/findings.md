# Draft review findings

## Revision 12 and historical URI compatibility

[Revision 12, §5.3](https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-12#section-5.3)
corrects the [revision 11 index discrepancies](https://github.com/OR13/rfc9231bis-test-vectors/issues/1).
C14N 1.1 without comments ends in `xml-c14n11` without a trailing `#`.
Exclusive C14N uses `2001/10/` without `TR/`. RSA-SHA224 uses `2001/04/`.
The draft recommends emitting correct identifiers and recognizing historical ones.

The [signed alias tests](../tests/test_uri_aliases.py) cover all nine marked
entries in §5.2. Both locked libraries (SignXML and python-xmlsec) verified
the canonical controls and rejected all nine historical spellings. The tests
record these compatibility gaps. Each case changes one method URI, checks
that the original signature fails, then re-signs and verifies the exact
SignedInfo bytes independently before probing both libraries. Rewriting a
signed URI before verification would invalidate the signature.

The [archived -11](../references/xmlsec-draft-11.txt) and
[archived -12](../references/xmlsec-draft-12.txt) have the same standalone
algorithm URI inventory in sections 3–4. The 18 originally covered PQ identifiers and
their XML encodings are unchanged. The X-Wing status clarification in §3.6.11
does not change the wire format. The deterministic generator retains its
original seed label to preserve the public fixture keys and signatures.

## Context is application policy as well as signed data

Section 3.3.17 requires the verifier to enforce an application-specified context. Merely verifying against whatever context the document carries is insufficient. The local adapter checks policy before invoking OpenSSL, and the corpus includes mismatched and absent application contexts. The 255-byte bound applies to decoded bytes, not base64 text length. Tests follow the draft's nonempty-context requirement for `eddsa-ed25519ctx`.

The 2026 XML URI namespace and context element are not passed to OpenSSL; the adapter maps them explicitly to the primitive and byte-valued context. Successful OpenSSL verification therefore demonstrates primitive interoperability, not native XML support.

## Encoding distinctions exercised

- ECDSA XML signatures are fixed-width r || s; most OpenSSL interfaces expect DER. The verifier converts explicitly, including 66-byte P-521 components.
- ML-DSA and SLH-DSA fixtures sign messages directly with context. Prehash variants are different operations.
- Same-size malformed ML-KEM ciphertexts produce implicit-rejection secrets; expecting an exception would be an incorrect negative test.
- CBC fixtures include non-PKCS#7 padding bytes, and prefix the IV. AEAD fixtures append the authentication tag and keep the nonce separate.
- HKDF uses a byte length, and includes the RFC 5869 case 1 known answer and the SHA-256 maximum expansion length.

The C14N 1.1 fixtures use simple trees where lxml's available canonical serializer agrees with the expected form. They do not establish general C14N 1.1 support for xml:base fixup or xml:id inheritance in SignXML/lxml; comprehensive canonicalization test suites remain separate work.
