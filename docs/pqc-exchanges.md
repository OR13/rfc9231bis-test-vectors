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

## ML-DSA context coverage in draft -12

The native CLI tests use fresh enveloped signatures and public keys for each
parameter set. The nonempty context is the six bytes of `xmlsec`. Each
successful verifier must reject both an altered payload and an independently
altered SignatureValue. The ML-DSA probes also supply a fresh wrong public key of the same parameter set.

| Native verifier | Absent context (44 / 65 / 87) | Nonempty context (44 / 65 / 87) |
| --- | --- | --- |
| libxmlsec | 3 verified | 3 verified |
| Rust xml-sec | 3 verified | 3 verified |
| Bergshamra | 3 verified | 3 rejected at signature verification |

Bergshamra reported `INVALID: signature value verification failed`. This
identifies a reproducible difference between the two sets of fixtures.
It does not establish the internal cause. Each rejection is tracked as an
expected failure only when the process returns 1 with that diagnostic.

## Reading URI evidence

The [registry snapshot](uri-registry.json) compares the exact W3C identifiers
against Santuario's default JCEMapper, libxmlsec's OpenSSL transform list,
and python-xmlsec's exposed Transform constants. Repeat with
`uv run --locked python -m scripts.pqc_audit.uri_registry` after building the
pinned Santuario and libxmlsec KEM targets in their default locations. Put
the JDK on PATH. The native probe runs separately from python-xmlsec to
avoid mixing installed libxmlsec versions.

A successful XML operation demonstrates handling of the identifier in that
role. Registry membership alone cannot establish message compatibility.
Santuario registers ML-KEM-768, decrypts GHC, and rejects the direct message.
A lookup miss describes only that registry. A private-key or runtime failure
alone leaves URI recognition unknown. A rejected outer GHC URI gives no
answer about the nested KEM. Algorithm checks in standalone providers never
supply an XML result, even if an XML library can use the same provider.

## Classical controls and GHC

The RSA-SHA256 control passed on 12 of 12 signature targets. RSA-OAEP
with AES-256-GCM passed on 10 of 11 encryption targets. The tested .NET
runtime rejected GCM and passed the separate CBC control.

[Classical GHC evidence](classical-ghc.json) records URI validation only.
Santuario accepted the ML-KEM-768 control URI and rejected both RSAES-KEM
and ECIES-KEM from the [W3C GHC Note](https://www.w3.org/TR/xmlsec-generic-hybrid/).
The chart shows RSAES-KEM as a separate check. The dashboard also reports registry lookups for libxmlsec and python-xmlsec. No classical GHC message was exchanged.

To repeat the URI check with the pinned compiled Santuario classes, run
`java -cp .interop/pqc-audit/santuario-main/target/classes scripts/pqc_audit/ClassicalGhc.java`.

## X-Wing XML probes

[Separate diagnostic results](xwing-xml.json) cover four builds. Three CLIs
(libxmlsec, Rust xml-sec and Bergshamra) passed the RSA-GCM control but
rejected the published PKCS#8 example key from Appendix D of the CFRG
X-Wing draft. The control file only starts the CLI. The probe requires
an explicit key import error and never treats a decryption mismatch as
evidence. No X-Wing encryption format was constructed for this check. A different key encoding or provider could yield
a different result. Santuario's GHC validator accepted the ML-KEM-768 URI
and rejected the X-Wing URI. No Santuario X-Wing decryption was attempted.

After running the live suite with its default build locations, run
`uv run --locked python -m scripts.pqc_audit.xwing_xml` with the same JDK
on PATH. The probe uses the compiled Santuario classes. These four capability
checks are separate from the live pytest totals.

Of the eleven XML encryption targets, only Santuario decrypted the ML-KEM-768
GHC message. Python supplies the independent test adapter for all three sizes.
There is no demonstrated GHC pair of distinct native XML stacks in this run.

## X-Wing primitive exchanges

Python reads each standalone XML EncryptedKey and supplies the extracted
ciphertext to Bouncy Castle 1.87. Java reconstructs the recipient key from
the seed, checks the public key, and decapsulates the published ciphertext.
Python checks the result against the published secret and decapsulates a
fresh Java ciphertext for each recipient. The XML processing is local to
Python. No native XML library support for the X-Wing URI is implied.

## Draft 12 coverage

[Draft -12](https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-12)
defines identifiers and encodings. The [binding tests](../tests/test_draft_bindings.py)
check each matrix URI against §5.2 in the [archived text](../references/xmlsec-draft-12.txt).
An index entry alone establishes no implementation support.

| Section | What the suite checks |
| --- | --- |
| §3.3.2 RSA-SHA256 | SHA-256 with PKCS#1 v1.5, signature URI and a two-way SignXML / Santuario control. |
| §§3.3.15, 3.3.17 ML-DSA | All three parameter sets, raw signature lengths after base64 decoding and context inside signed SignatureMethod. [Boundary tests](../tests/test_pq_boundaries.py) cover malformed lengths, prehash substitution and wrong keys. [Context tests](../tests/test_vectors.py) cover the 255-byte limit and application policy. |
| §3.6.9 ML-KEM | Six [native documents](../vectors/encryption) cover both producers and all three sizes. Decode the exact CipherData, decapsulate and authenticate the plaintext. Direct use of the secret for AES-GCM is the tested libraries’ choice. The draft describes a KDF as typical. |
| §3.6.11 X-Wing | [Three known answers](../tests/test_xwing.py), exact URI, base64 ciphertext, sizes and invalid inputs. No confirmed native XML pair. |
| §3.8.1 HKDF | [Santuario GHC fixture](../tests/test_santuario_interop.py) with ordered PRF, Salt, Info and KeyLength, HMAC-SHA256 and a 32-byte wrapping key. This covers the parameters used in the fixture. |
| §5.2 XMLENC11 and GENERIC references | RSA-OAEP key transport and AES-256-GCM content encryption. The GHC wrapper and nested KEM are checked separately. RSAES-KEM and ECIES-KEM have URI probes only. |

Run `uv run --locked python -m pytest -q tests/test_draft_bindings.py tests/test_xwing.py tests/test_santuario_interop.py tests/test_vectors.py tests/test_pq_boundaries.py`.
For fresh native captures, run
`uv run --locked python -m scripts.pqc_audit.native_kem_pair .interop/build-kem/apps/xmlsec1 .interop/xml-sec/target/release/xmlsec1 .interop/fresh-run --capture .interop/captures`
with a new run directory. Captures use the public corpus keys and fresh randomness.
Verify by decryption. The encrypted bytes change between runs.

## Additional primitive providers

The [provider report](provider-checks.json) records 29 passes for Bouncy Castle
1.87 and 11 for OpenSSL 3.6.4. Both verified RSA-SHA256 and decrypted the
RSA-OAEP / AES-256-GCM control (one combined case). OpenSSL also verified
six ML-DSA primitive signatures and checked three ML-KEM fixtures.
X-Wing was untested in OpenSSL. Bouncy Castle passed all 27 cases below,
as did [Cloudflare CIRCL v1.6.5](https://github.com/cloudflare/circl/tree/v1.6.5)
and [Noble post-quantum 0.8.0](https://www.npmjs.com/package/@noble/post-quantum/v/0.8.0).
These results are excluded from the twelve XML stacks and live pytest totals.

| Input | Cases per provider | Checks |
| --- | ---: | --- |
| ML-DSA-44, 65, 87 | 21 | Verify canonical SignedInfo with the supplied context. Reject a changed signature and a wrong context. Includes binary and 255-byte contexts and wrapped base64. |
| ML-KEM-512, 768, 1024 | 3 | Reconstruct each public key, decapsulate the stored ciphertext and return a fresh encapsulation for Python to check. |
| X-Wing | 3 | Reconstruct the public key and decapsulate the Appendix C ciphertext from XML. Python checks a fresh encapsulation from each provider. |

The [runner](../scripts/pqc_audit/provider_checks.py) handles XML in Python.
The providers receive byte strings. They do not resolve references, validate
the XML structure or apply application policy. The ML-KEM cases use primitive
fixtures independently of the direct and GHC profiles.

Run `uv run --locked python -m scripts.pqc_audit.provider_checks` with Go
1.26.1, Node 26.15.0, npm, OpenSSL 3.6.4 and JDK 27. Set `PQC_BCPROV`
to the bcprov-jdk18on 1.87 jar if outside the default Maven cache.
The runner verifies its SHA-256 against the recorded X-Wing run. The runner uses the checked-in Go module
and installs the npm lockfile in a temporary directory with scripts disabled.
The first run needs network access or populated dependency caches.

## Passing native pairs

* **SignXML 5.4.0 ↔ Santuario merged main:** all three ML-DSA parameter sets with
  absent context. Each library produces XML that the other verifies, including
  the referenced payload. Both reject changed payloads, changed signatures and
  wrong public keys. Santuario still rejects nonempty contexts.
* **libxmlsec/OpenSSL ↔ xml-sec/RustCrypto:** direct ML-KEM-512/768/1024 + AES-256-GCM,
  both producer/consumer directions for all three parameter sets. Python also
  produces direct-profile messages for both native consumers. Both reject wrong recipient keys, altered
  encapsulations, one-byte truncations and extensions, and changed GCM tags without writing plaintext. Python also
  independently decapsulates and decrypts both native ciphertexts.

## Fixture checks with the Python adapter

These results do not count as independent XML pairs.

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
| Rust Bergshamra | All three ML-DSA sets verify with absent context. All reject nonempty context | ML-KEM private-key import rejects |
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

The X-Wing probe uses `javac` and `java` under `JAVA_HOME` and the
`org.bouncycastle:bcprov-jdk18on:1.87` JAR in the local Maven repository.
Set `PQC_BCPROV` for an alternate JAR path. On a fresh checkout, fetch it
with `mvn dependency:get -Dartifact=org.bouncycastle:bcprov-jdk18on:1.87`.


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
export JAVA_HOME=/path/to/jdk-27/Contents/Home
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
and execution date are recorded in that JSON report. The December 19 live run
passed **63 cases with 29 expected failures** (92 total). The
[December 12 run](https://github.com/OR13/rfc9231bis-test-vectors/blob/8637626/docs/pqc-exchanges.json)
had 48 passes and 26 expected failures. The 15 additional ML-DSA cases
contributed 12 passes and three Bergshamra context rejections. The three X-Wing primitive exchanges passed.
The separate core release run passed **999 tests with one skip and one
expected failure**. Across both runs, **1,062 passed, one skipped and 30
were expected failures**.
Expected failures denote remaining capability gaps, not successful interoperability.

The remaining work is implementation support for the blocked targets, broader
parameter/context coverage, and real SAML bindings, metadata trust and rollout
policy. Supporting an algorithm in a primitive provider alone does not satisfy
these XML interoperability tests.
