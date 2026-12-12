# Live PQ signing and encryption exchanges

The opt-in [pytest suite](../tests/test_cross_stack_exchanges.py) runs actual
signed XML and ciphertext exchanges across twelve XML implementations. It
extends the [initial audit](pqc-interop-audit.md), replacing RSA-key dispatch
probes with actual PQ keys and complete messages for the representative
ML-DSA-65 and ML-KEM-768 cases. The direct SignXML/Santuario pair also exercises
ML-DSA-44 and ML-DSA-87. Additional encryption exchanges exercise ML-KEM-512,
768 and 1024 in both the direct and GHC profiles.

Santuario now uses merged main commit
`e7839a5cb9c6e666af79d108a74758a9a12709d2` (4.0.5-SNAPSHOT, BC 1.87).
[ML-KEM #652](https://github.com/apache/santuario-xml-security-java/pull/652)
merged December 10 and [ML-DSA #651](https://github.com/apache/santuario-xml-security-java/pull/651)
merged December 11, 2026. This is tested main-branch code, not a release claim.
The [December 4 report](https://github.com/OR13/rfc9231bis-test-vectors/blob/ac97315/docs/pqc-exchanges.json)
remains the historical PR-build snapshot.

These are synthetic XML profiles, not complete SAML login flows. No crypto
algorithm implementation is patched or registered by these tests. Thin adapters
connect each library's public API to the fixtures; their scope is explicit below.

## Passing native pairs

* **SignXML 5.4.0 ↔ Santuario merged main:** all three ML-DSA parameter sets with
  absent context. Each library produces XML that the other verifies, including
  the referenced payload. Both reject changed payloads, changed signatures and
  wrong public keys. Santuario still rejects nonempty contexts.
* **libxmlsec/OpenSSL ↔ xml-sec/RustCrypto:** direct ML-KEM-512/768/1024 + AES-256-GCM,
  both producer/consumer directions for all three parameter sets. Python also
  produces direct-profile messages for both native consumers. Both reject wrong recipient keys, altered
  encapsulations and changed GCM tags without writing plaintext. Python also
  independently decapsulates and decrypts both native ciphertexts.
* **Santuario merged main ↔ Python:** the Generic Hybrid Cipher / HKDF / AES Key
  Wrap profile across ML-KEM-512/768/1024, with fresh fixtures, independent exact-plaintext checks and
  wrong-key/encapsulation/wrapped-key/tag negatives.
* **libxmlsec ↔ Python:** fresh direct-profile ciphertexts in both directions,
  independently verified, with wrong-key/encapsulation/tag negatives.

The Rust result is additional native encryption interop, not a fix for the
Java/native profile mismatch. Generic Hybrid Cipher and direct ML-KEM are still
different wire profiles. No algorithm URI or ciphertext is rewritten to turn a
failure into a pass.

## Coverage by implementation

The matrix below retains representative ML-DSA-65 / ML-KEM-768 cases across
all twelve targets. The additional 512/1024 exchanges apply only to the
explicit pairs above; they are not claims about every target.

| Implementation | ML-DSA signing/verification | ML-KEM encryption/decryption |
| --- | --- | --- |
| Santuario Java | Direct bidirectional SignXML pairing passes without context | GHC profile passes bidirectionally with Python; direct profile rejects |
| libxmlsec native | Actual ML-DSA XML verification passes; original suite also exercises reverse signing | Direct profile passes bidirectionally with Rust and Python; GHC rejects |
| Rust xml-sec | Actual ML-DSA XML verification and payload rejection pass | Direct profile passes bidirectionally with libxmlsec; GHC rejects on key selection |
| Rust Bergshamra | Actual ML-DSA XML verification and payload rejection pass | ML-KEM private-key import rejects |
| SignXML 5.4.0 | Actual signatures and reverse signing pass; direct Java pairing passes | Not applicable: SignXML has no XML Encryption API |
| python-xmlsec 1.3.18 | Actual ML-DSA key import rejects | Actual ML-KEM key import rejects |
| XML-Security-C 3.0.0 | Actual PQ certificate cannot resolve to a native verification key | OpenSSL reads the private key, but XML-Security-C's native key factory returns null for its public key |
| .NET 10 SignedXml / EncryptedXml | Actual PQ certificate path rejects; ML-DSA unavailable on tested macOS runtime | ML-KEM unavailable on tested macOS runtime; stock AES-GCM XML control also rejects, RSA-CBC control passes |
| xmlseclibs | Actual fixture fails at unsupported signature-key type | Actual direct/GHC ciphertext fails at unsupported transport-key type |
| SimpleSAMLphp xml-security | Actual fixture fails at unsupported signature algorithm | Actual direct/GHC ciphertext fails at unsupported transport algorithm |
| Node xml-crypto / xml-encryption | Actual fixture fails at unsupported signature algorithm | Actual direct/GHC ciphertext fails at unsupported transport algorithm |
| Go goxmldsig / crewjam xmlenc | Actual PQ certificate supplied; signature algorithm unsupported | Real Go ML-KEM decapsulation key supplied; direct/GHC transport algorithms unsupported |

Unsupported cases are expected failures with specific diagnostic matching, not
successful PQ interoperability. Crashes, missing tools, failed classical controls,
and unrecognized errors fail test setup or assertions. An unexpected new native
success becomes a passing case; it is not forced to remain unsupported.

Every signing target first verifies an RSA XML control. Encryption targets first
decrypt an independently produced RSA-OAEP/AES-256-GCM control, except .NET,
which uses RSA-OAEP/AES-256-CBC. CBC is only an interoperability control; no
authenticated-encryption claim is made for it. The GCM controls reject altered
tags and wrong keys. SimpleSAMLphp now exercises full XML reference and signature
validation, not just verification of canonical SignedInfo bytes.

The synthetic PQ certificate binds the real PQ public key but is signed with a
public test RSA issuer key. It is supplied as an out-of-band test trust input;
these tests do not claim quantum-resistant certificate/metadata distribution.

## Profiles and adapters

Signing uses one enveloped `Envelope` reference, exclusive canonicalization and
SHA-256 reference digest. The Java pair uses a detached `Payload` reference,
also with exclusive canonicalization and SHA-256. Native CLIs receive an
unsigned KeyName hint where necessary, without altering SignedInfo or payload.

Encryption uses whole XML elements. Both PQ profiles use ML-KEM and
AES-256-GCM; one uses the shared secret directly as the content key, while the
other derives a wrapping key with HKDF and wraps a separate content key. The
suite first independently checks the stored Java GHC ciphertext, then creates
fresh Python ciphertexts for the native consumers.
The all-parameter tests use PyCryptodome KEM keys and its pinned
`_encaps`/`_decaps` test adapters, with cryptography for AES-GCM/HKDF/key wrap.
Cryptography exposes no ML-KEM-512 key API in this environment. The original
768-only checks retain cryptography/OpenSSL KEM verification.

The XML-Security-C signing adapter retains the explicit URI resolver workaround
documented in the initial audit. Its encryption adapter uses the OpenSSL key
loader and XML-Security-C's key factory and cipher API. SimpleSAMLphp's synthetic
Envelope class extends its supplied example element and delegates verification
to its native traits; it does not implement XML signature verification itself.

## Run the suite

First provision the pinned packages, native binaries and Java source checkouts
using [the audit instructions](pqc-interop-audit.md#reproduction) and
[Rust build instructions](additional-implementations.md#reproduce).
Except for Santuario, source revisions and dependency locks remain those of the
initial audit. The new Santuario pin is in
[`references/pqc-audit/santuario.json`](../references/pqc-audit/santuario.json).
Provision it without modifying the historical checkouts:

```sh
git clone https://github.com/apache/santuario-xml-security-java.git .interop/pqc-audit/santuario-main
git -C .interop/pqc-audit/santuario-main checkout --detach e7839a5cb9c6e666af79d108a74758a9a12709d2
```

The suite verifies the Java and PHP source revisions and rejects tracked source
modifications in their implementation directories. Native binaries must be built
from the documented pins; overridden binary paths are the caller's responsibility.

Set `PQC_AUDIT_HOME` to the directory containing `node`, `go`, `xmlseclibs`,
`php-xml-security`, `santuario-main`, and the built
XML-Security-C tree. Its default is `.interop/pqc-audit`.

Build libxmlsec's optional ML-KEM transport from the same pinned source used by
`scripts/build_xmlsec.py`. On macOS, after provisioning that source:

```sh
mkdir -p .interop/build-kem
(cd .interop/build-kem && ../xmlsec/configure \
  --with-openssl=/opt/homebrew/opt/openssl@3.6 --with-default-crypto=openssl \
  --disable-crypto-dl --without-gnutls --without-nss --without-gcrypt \
  --without-libxslt --enable-ml-dsa --enable-slh-dsa --enable-ml-kem && \
  make -j4 CFLAGS='-O2 -Wno-error=newline-eof')
export PQC_LIBXMLSEC_KEM="$PWD/.interop/build-kem/apps/xmlsec1"
```

Build the additional XML-Security-C decryption adapter on macOS:

```sh
audit="$PWD/.interop/pqc-audit"
c++ -std=c++11 scripts/pqc_audit/exchange-shibboleth.cpp \
  -I"$audit/xml-security-c-3.0.0" -I/opt/homebrew/opt/xerces-c/include \
  -I/opt/homebrew/opt/openssl@3.6/include \
  -L"$audit/xml-security-c-3.0.0/xsec/.libs" -L/opt/homebrew/opt/xerces-c/lib \
  -L/opt/homebrew/opt/openssl@3.6/lib -lxml-security-c -lxerces-c -lcrypto \
  -o "$audit/shibboleth-decrypt"
```

Then run, adjusting tool paths for your installation:

```sh
export OPENSSL=/opt/homebrew/opt/openssl@3.6/bin/openssl
export OPENSSL_LIBCRYPTO=/opt/homebrew/opt/openssl@3.6/lib/libcrypto.3.dylib
export JAVA_HOME=/path/to/jdk-25/Contents/Home
export PQC_MAVEN=/path/to/maven/bin/mvn
export PQC_DOTNET=/path/to/dotnet-10/dotnet
export PQC_LIBXMLSEC_KEM=/path/to/kem-build/apps/xmlsec1
PQC_EXCHANGE_RUN=1 uv run --locked pytest -q tests/test_cross_stack_exchanges.py -rx
```

Optional binary overrides: `PQC_LIBXMLSEC_SIGNATURE`, `PQC_RUST_XML`,
`PQC_BERGSHAMRA`. Defaults use the original repository-local `.interop` builds.
The suite creates temporary public fixtures and copies its JUnit tests into the
pinned local Java test trees; it does not modify implementation source.

Without `PQC_EXCHANGE_RUN=1`, these external-runtime tests skip explicitly. With
it set, unavailable prerequisites are errors rather than silently skipped tests.
The suite writes per-case evidence and fixture SHA-256 hashes to
`$PQC_AUDIT_HOME/live-exchanges.json`; override with `PQC_EXCHANGE_REPORT`.
The recorded run is [pqc-exchanges.json](pqc-exchanges.json). Validation counts
and execution date are recorded in that JSON report. The December 12 live run
passed **48 cases with 26 expected failures** (74 total), compared with 34
passes in the December 4 run. The complete suite passed **999 tests, with
1 skip and 27 expected failures**.
Expected failures denote remaining capability gaps, not successful interoperability.

The remaining work is implementation support for the blocked targets, broader
parameter/context coverage, and real SAML bindings, metadata trust and rollout
policy. Supporting an algorithm in a primitive provider alone does not satisfy
these XML interoperability tests.
