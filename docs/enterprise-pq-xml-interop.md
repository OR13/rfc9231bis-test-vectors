# Enterprise XML security: evidence and post-quantum interoperability

Historical snapshot: [the current live report](pqc-exchanges.md) supersedes the
PR-build status, parameter coverage and one-direction profile checks below.
Santuario ML-KEM #652 and ML-DSA #651 are now merged and tested on pinned main.

Checked December 3, 2026. These are synthetic tests of pinned libraries, not
evidence that an enterprise product or hosted service has enabled PQ XML. The
same primitive or algorithm URI does not imply the same XML profile.

## New results on macOS

| Wire profile | Producer and verifier | Result |
| --- | --- | --- |
| XML Signature, ML-DSA-44/65/87, absent or nonempty draft SignatureContext | libxmlsec/OpenSSL ↔ structured-world/xml-sec/RustCrypto | **12 of 12** cross-library verifications passed (6 cases × 2 directions). Each verifier rejected a changed payload in every case. No URI or context translation. |
| XML Encryption, direct ML-KEM-768 + AES-256-GCM | libxmlsec/OpenSSL ↔ Python cryptography and independent XML processing | **Both directions passed**, with exact plaintext and a native self-control. libxmlsec rejected a wrong recipient, altered encapsulation, and altered GCM tag without writing output. |
| XML Encryption, ML-KEM-768 with Generic Hybrid Cipher + HKDF-SHA-256 + AES-256-KW + AES-256-GCM | Santuario PR #652 ↔ Python | **Both directions passed** for this profile. See the [Santuario cross-test](santuario-mlkem-interop.md); the reverse run used a Java-generated key pair, Python-produced XML and native Java decryption. Exact plaintext passed, and four invalid cases were rejected. |
| Same Santuario fixture, presented to libxmlsec | Santuario PR #652 → libxmlsec | **Rejected**. In verbose mode libxmlsec fails transform lookup for the outer Generic Hybrid Cipher URI. The original document and a repeat with only a recipient KeyName hint both failed; no encrypted bytes or algorithm URIs were changed. The opposite native direction was not executed. |

The libxmlsec direct transport uses the draft ML-KEM URI on
`EncryptedKey/EncryptionMethod`, stores the 1,088-byte encapsulation in its
`CipherValue`, and uses the 32-byte KEM shared secret directly as the AES-256
content key. Santuario puts the ML-KEM URI inside Generic Hybrid Cipher
parameters and carries the encapsulation followed by a 40-byte wrapped
content key. Agreeing on [the ML-KEM-768 URI](https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-11#section-3.6.9)
alone does not make those profiles compatible. This is not a test of which
binding a future standard should require.

## Where these stacks show up

| Stack | First-party enterprise evidence | PQ XML status |
| --- | --- | --- |
| **libxmlsec / OpenSSL** | [RHEL 10 documents xmlsec1-openssl](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/considerations_in_adopting_rhel_10/changes-to-packages). [OneLogin's Python SAML toolkit](https://github.com/SAML-Toolkits/python3-saml/blob/master/src/onelogin/saml2/utils.py) calls Python xmlsec, the [libxmlsec binding](https://github.com/xmlsec/python-xmlsec). [SonicWall lists libxmlsec in third-party notices](https://www.sonicwall.com/medialibrary/legal/third-party-licenses/L/libxmlsec1.pdf). | Upstream publishes experimental PQ work. Results here are for the specific development revision and enabled OpenSSL features below, not the versions shipped by these vendors or a test of their SAML support. |
| **Santuario / Java WS-Security** | [Keycloak SAML Core](https://central.sonatype.com/artifact/org.keycloak/keycloak-saml-core/26.5.5) depends on Santuario; [Red Hat documents Keycloak SAML](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.6/html/server_administration_guide/sso_protocols). [Google-hosted Gerrit SAML plugin source](https://gerrit.googlesource.com/plugins/saml/%2B/985bedd56b8fc752a3e1849188048fa198d32d85/external_plugin_deps.bzl) lists Santuario. [CXF uses WSS4J](https://cxf.apache.org/docs/ws-securitypolicy.html), which uses Santuario. | [WSS4J #736](https://github.com/apache/ws-wss4j/pull/736) is a draft for ML-DSA and ML-KEM at the SOAP/WS-Security layer; useful next application-level test, not an independent XML cryptography implementation or verified product deployment. |
| **Microsoft .NET** | [SignedXml](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.xml.signedxml) is the Microsoft XML signature stack; [.NET 10](https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries) ships PQ primitives. | No native PQ XML support verified. The inspected [XML algorithm dispatch](https://raw.githubusercontent.com/dotnet/runtime/main/src/libraries/System.Security.Cryptography.Xml/src/System/Security/Cryptography/Xml/CryptoHelpers.cs) does not list the draft PQ methods. A custom registration would not prove stock interop. |
| **IBM DataPower** | [IBM's Encrypt action](https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=actions-encrypt) documents XML Encryption and WS-Security and lists RSA-OAEP transport for the documented action. | No documented PQ XML transport found and no appliance tested. |

These distribution, dependency, and licensing sources establish relevance,
not market share or deployed PQ use. Do not count downstream users of the
same engine as independent interoperating implementations.

## Additional upstream evidence, not rerun here

- [SignXML 5.4.0](https://pypi.org/project/signxml/5.4.0/) ships native XML
  signing and verification for ML-DSA-44/65/87. Its merged
  [PR #309](https://github.com/XML-Security/signxml/pull/309) reports reciprocal
  verification with libxmlsec for all three and includes libxmlsec-generated
  fixtures. This is an upstream result, not part of the local matrix above.
- [Keycloak's 27.0 PQ SAML implementation milestone](https://github.com/keycloak/keycloak/issues/50292)
  is open, with separate work for Santuario algorithms and dual signature
  validation. It establishes a downstream target, not deployed support or
  measured user coverage. A new independent pairing to test is SignXML 5.4.0
  and pinned Santuario [PR #651](https://github.com/apache/santuario-xml-security-java/pull/651)
  with ML-DSA-65, no explicit SignatureContext, an out-of-band pinned certificate,
  an exact verified payload reference, and tampered-payload rejection.

## Reproduce the new live results

On macOS the two libxmlsec builds use [commit eb3cd78](https://github.com/lsh123/xmlsec/commit/eb3cd78a4731aaff7b69818d212071a6fd1d75fd),
CLI identifies as 1.3.14, with OpenSSL 3.6.4. The signature build uses
`--enable-ml-dsa --enable-slh-dsa`; the separate encryption build uses
`--enable-ml-kem`. No source patches or custom algorithm registrations.
Released [libxmlsec 1.3.13](https://github.com/lsh123/xmlsec/blob/1.3.13/src/strings.c#L380-L408)
uses older experimental PQ URIs, not the ones registered by the exact
development build above. Do not substitute a system package based on the
transform name alone.
Rust is [7d1795c](https://github.com/structured-world/xml-sec/tree/7d1795cd8a0747aac7cf224603d670502bc75935),
built with `experimental-pq`, default RustCrypto, and the corpus's saved Cargo
lock (SHA-256 `1763d099dc4f61b08856e386541fbe40057afafa3c8cf6ed053ab24570a1e2d8`).

Use the [signature build instructions](native-xml.md#reproduce) and
[Rust build instructions](additional-implementations.md#reproduce). For the KEM
build, configure the same unmodified libxmlsec checkout in a separate empty
build directory with `--enable-ml-kem` instead of the signature flags
(use the same OpenSSL prefix and other build options). Check
`xmlsec1 --list-transforms` for `ml-kem-768`.

```sh
uv run --locked python -m scripts.check_native_mldsa \
  /path/to/signature-build/apps/xmlsec1 /path/to/rust/target/release/xmlsec1 /tmp/native-ml-dsa
uv run --locked python -m scripts.check_libxmlsec_mlkem \
  /path/to/kem-build/apps/xmlsec1 /tmp/native-ml-kem
```

Each command requires a new output directory and uses public synthetic test
keys. The XML Signature fixtures use one local reference, exclusive
canonicalization, and SHA-256 payload digest; trust is configured out of band.
The KEM check handles a single bounded fixture profile, not a general
production XML Encryption policy.
