# PQC interop audit, December 4, 2026

Current results: [December 12 live exchanges](pqc-exchanges.md) use merged
Santuario main. PR #652 merged December 10 and PR #651 December 11, 2026.
References to open PRs below describe the historical audit, not current status.

Tracking: [Java #3](https://github.com/OR13/rfc9231bis-test-vectors/issues/3),
[native Shibboleth #4](https://github.com/OR13/rfc9231bis-test-vectors/issues/4),
[.NET #5](https://github.com/OR13/rfc9231bis-test-vectors/issues/5),
[PHP #6](https://github.com/OR13/rfc9231bis-test-vectors/issues/6),
[Node #7](https://github.com/OR13/rfc9231bis-test-vectors/issues/7),
[Go #8](https://github.com/OR13/rfc9231bis-test-vectors/issues/8),
[Python/native #9](https://github.com/OR13/rfc9231bis-test-vectors/issues/9),
[encryption profiles #10](https://github.com/OR13/rfc9231bis-test-vectors/issues/10).

These are executed library audits. They do not establish end-to-end SAML,
HTTP-Redirect signing, metadata trust, deployment adoption, or 65% user coverage.
An unsupported algorithm is an unresolved capability gap, not passing PQ interop.
The [machine-readable report](pqc-interop-audit.json) contains per-case diagnostics,
versions, source revisions and precise probe scopes.
Audit commands can exit successfully while recording unsupported capabilities;
inspect the result fields before making interoperability claims.

## Results and next work

| Target | Executed result | Remaining work |
| --- | --- | --- |
| Santuario signature PR #651 at `1dd5609` / OpenJDK 25.0.1 | RSA control plus ML-DSA-44/65/87 without context verified and re-signed. Java-generated reverse keys/signatures independently verified with PyCryptodome and OpenSSL, including XML reference/profile checks. Payload, signature and wrong-key negatives rejected. Three nonempty-context cases explicitly rejected. | Context support, explicit-empty/boundary contexts, more provider coverage, SAML integration. JDK rejects the corpus private-key encoding; public-key import works. Fresh Java reverse keys avoid hiding this import limitation. |
| Santuario encryption PR #652 at `b108872` | Fresh Java → Python and Python → Java ML-KEM-768 profile checks passed, with four reverse negatives. | Other parameter sets, application integration and profile convergence. |
| XML-Security-C 3.0.0 / OpenSSL 3.6.4 | RSA XML control and altered-payload rejection pass; all 30 PQ signature fixture dispatch probes reject unregistered URIs. | PQ algorithm/key implementation; native encryption probes and SAML integration. |
| .NET 8.0.22 and 10.0.15 `SignedXml` | RSA XML control and altered-payload rejection pass; 30 PQ signature dispatch probes reject missing SignatureDescription. | PQ key/signature integration, EncryptedXml audit and downstream SAML tests. |
| xmlseclibs at `67e191c` / PHP 8.6.0 | Full RSA XML control and altered-payload rejection pass; 30 PQ signature constructors reject Invalid Key Type. | PQ key/URI implementation, XML encryption and SAML tests. This is a development revision, not a release claim. |
| SimpleSAMLphp xml-security at `fad3f9f` | RSA canonical SignedInfo primitive verifies and altered SignedInfo fails. Signature factory rejects all 30 PQ entries; key-transport factory rejects all three ML-KEM URIs after an RSA-OAEP construction control. | Full XML controls, encryption roundtrips and PQ implementations. Factory tests do not establish full XML verification. |
| xml-crypto 6.4.0 / Node 24.13.0 | RSA XML control and altered-payload rejection pass; 30 PQ signature URIs unsupported. | PQ signature implementation and Node-SAML integration. |
| xml-encryption 6.0.2 | RSA-OAEP/AES-256-GCM roundtrip passes; three ML-KEM transport URI probes reject unsupported algorithms. | KEM XML binding and key APIs; real PQ ciphertext checks. |
| goxmldsig 1.6.1 / Go 1.26.1 | RSA XML control and altered-payload rejection pass; 30 PQ signature dispatch probes reject unknown methods. | PQ signature/key APIs and SAML integration. |
| crewjam/saml 0.6.3 xmlenc | Independently decrypts Node's RSA-OAEP/AES-GCM fixture to exact plaintext; three ML-KEM dispatch probes reject unimplemented algorithms. | PQ transport implementation and real PQ ciphertext checks. |
| SignXML 5.3.1 and python-xmlsec 1.3.18 / bound libxmlsec 1.3.13 | RSA controls pass; 30 PQ entries absent from each exposed method/transform registry. | Wrapper/version upgrades and key APIs; native CLI support does not imply Python binding support. |
| SignXML 5.4.0 | All six ML-DSA cases (three parameter sets, absent/nonempty contexts) verify, reject changed payloads, and sign reverse fixtures checked independently for reference digest and PyCryptodome signature. Explicit expected context is configured. All 24 SLH-DSA entries unsupported. | Wrong-key/signature/context-policy negatives, boundary cases, direct Java pairing and SAML integration. |
| Pinned libxmlsec ↔ Rust xml-sec | All 12 ML-DSA cross-library directions and payload negatives pass again. | SAML integration; remaining algorithm/context coverage as recorded in the original reports. |

The 30 PQ signature fixtures represent fifteen algorithm URIs with absent and
nonempty contexts. The common enveloped fixtures have one `#fixture` reference,
enveloped-signature and exclusive-C14N transforms, and SHA-256 digest. They are
synthetic XML, not SAML assertions. Java uses the original detached corpus
profile and a matched classical control.

For .NET, Go and XML-Security-C, PQ probes deliberately retain the RSA control
key/certificate to reach stock URI dispatch. They cannot demonstrate PQ key
import or cryptographic verification. Node/xmlseclibs receive the fixture public
key but reject the algorithm first. No custom algorithm handlers are registered.

## ML-KEM profile mismatch: both native directions

The libxmlsec direct profile puts the 1,088-byte ML-KEM-768 encapsulation in
EncryptedKey/CipherValue and uses the shared secret directly for AES-256-GCM.
Santuario uses Generic Hybrid Cipher, a KDF and AES Key Wrap, carrying the
encapsulation followed by the wrapped content key.

* Santuario → libxmlsec fails at Generic Hybrid Cipher transform dispatch, both
  with the original fixture and with only an unsigned recipient KeyName hint.
* libxmlsec → Santuario reaches KTS unwrapping and rejects with
  `unwrap data must be at least 16 bytes`. There is no wrapped content key after
  the encapsulation. A Santuario fixture using the same recipient key decrypts
  successfully before this negative check.
* Both native profiles independently interoperate with their Python adapters.

Issue #10 remains open: successful cross-native encryption needs an agreed wire
profile and implementation changes. No ciphertext or algorithm URI was rewritten
to manufacture compatibility. The W3C term Generic Hybrid Cipher here does not
by itself mean a classical-plus-PQ cryptographic combiner.

## Harness/environment findings

The XML-Security-C stock `xsec-checksig` executable segfaults: provider setup
passes a null default URI resolver into `XSECEnv::setURIResolver`, which calls
`clone()`. The small [C++ adapter](../scripts/pqc_audit/shibboleth.cpp) configures
a resolver that refuses external references before creating the signature.
Library source and algorithm registrations remain unchanged. The embedded RSA
certificate is supplied by this synthetic harness, not trusted from arbitrary
input. A production verifier needs independently configured trust.

An initial XML-Security-C build accidentally selected OpenSSL 4 through pkg-config
and failed on removed `ERR_remove_state`. Explicit OpenSSL 3.6 pkg-config selection
builds unmodified source successfully. The initial Python suite likewise aborted
in native libcrypto loading with the ambient environment. Explicit matching
`OPENSSL` and `OPENSSL_LIBCRYPTO` paths avoid that failure.

The baseline suite then passed 950 tests, with one documented skip and one expected
failure. Issue #1 also gains a negative dispatch case for the erroneous exclusive
C14N `/TR/` WithComments URI. Draft correction remains external work; no message
was sent to the draft author or an IETF list.

## Reproduction

Run from the repository root. Use a new local audit directory; all keys are
public test material. Package locks are in [references/pqc-audit](../references/pqc-audit/).
Runtime prerequisites: Python/uv, Node/npm, Go, PHP/Composer, .NET SDK, JDK/Maven;
the native build additionally needs C++, pkg-config, Xerces-C and OpenSSL 3.6.
No services need to run.

```sh
export OPENSSL=/opt/homebrew/opt/openssl@3.6/bin/openssl
export OPENSSL_LIBCRYPTO=/opt/homebrew/opt/openssl@3.6/lib/libcrypto.3.dylib
audit="$PWD/.interop/reproduce-pqc"
mkdir "$audit"
uv run --locked python -m scripts.pqc_audit.prepare "$audit/fixtures"

mkdir "$audit/node" "$audit/go"
cp references/pqc-audit/node-package.json "$audit/node/package.json"
cp references/pqc-audit/node-package-lock.json "$audit/node/package-lock.json"
npm ci --ignore-scripts --prefix "$audit/node"
cp scripts/pqc_audit/node*.cjs "$audit/node/"
node "$audit/node/node.cjs" "$audit/fixtures"
node "$audit/node/node-encryption.cjs" "$audit/fixtures"
cp references/pqc-audit/go.mod references/pqc-audit/go.sum "$audit/go/"
cp scripts/pqc_audit/go*.go "$audit/go/"
(cd "$audit/go" && go run -mod=readonly go.go ../fixtures)
(cd "$audit/go" && go run -mod=readonly go-encryption.go ../fixtures)

cp -R scripts/pqc_audit/dotnet "$audit/dotnet"
dotnet run --project "$audit/dotnet" -- "$audit/fixtures"
# With an installed .NET 8 SDK, use -p:TargetFramework=net8.0.
uv run --locked python -m scripts.pqc_audit.python "$audit/fixtures"
uv run --with signxml==5.4.0 python -m scripts.pqc_audit.python "$audit/fixtures"
```

PHP (Composer is invoked as `composer` below):

```sh
git clone https://github.com/robrichards/xmlseclibs.git "$audit/xmlseclibs"
git -C "$audit/xmlseclibs" checkout --detach 67e191c1484a58dbc780fadacdb70f05e90ebac2
git clone https://github.com/simplesamlphp/xml-security.git "$audit/php-xml-security"
git -C "$audit/php-xml-security" checkout --detach fad3f9f3f8f3d75fc70eb3a7d09545009a36240d
cp references/pqc-audit/xmlseclibs-composer.lock "$audit/xmlseclibs/composer.lock"
cp references/pqc-audit/simplesamlphp-composer.lock "$audit/php-xml-security/composer.lock"
composer install --working-dir="$audit/xmlseclibs" --no-dev --no-plugins --no-scripts
composer install --working-dir="$audit/php-xml-security" --no-dev --no-plugins --no-scripts
php scripts/pqc_audit/php.php "$audit/fixtures" "$audit/xmlseclibs" "$audit/php-xml-security"
```

Santuario signatures (JDK 25; `JAVA_HOME` must select it):

```sh
git clone https://github.com/apache/santuario-xml-security-java.git "$audit/santuario"
git -C "$audit/santuario" fetch origin pull/651/head
git -C "$audit/santuario" checkout --detach 1dd5609f7f459e8d9c9f06197708185da546d0bc
uv run --locked python -m scripts.pqc_audit.java_fixtures prepare "$audit/java-fixtures"
cp scripts/pqc_audit/PqcInteropTest.java "$audit/santuario/src/test/java/org/apache/xml/security/test/dom/signature/"
mvn -f "$audit/santuario/pom.xml" -B -Dtest=PqcInteropTest -Dinterop.dir="$audit/java-fixtures" test
uv run --locked python -m scripts.pqc_audit.java_fixtures verify "$audit/java-fixtures"
```

Inspect the individual Surefire XML report: one JUnit test executes seven
fixtures. Maven's later zero-test execution summary is not the evidence; the
`PqcInteropTest` report must contain one executed test, no failures/errors/skips,
and the TSV must contain all seven cases. The independent verifier requires
all four reverse XML outputs.

Native encryption and cross-profile checks use the previously documented
[libxmlsec KEM build](enterprise-pq-xml-interop.md) and JDK 21+ for Santuario
(the new runs used JDK 25.0.1 and the Bouncy Castle profile):

```sh
uv run --locked python -m scripts.check_libxmlsec_mlkem /path/to/kem-build/apps/xmlsec1 "$audit/native-kem"
scripts/santuario/run.sh "$audit/santuario-kem"
cp scripts/pqc_audit/CrossProfileTest.java "$audit/santuario-kem/santuario/src/test/java/org/apache/xml/security/test/dom/encryption/"
mvn -f "$audit/santuario-kem/santuario/pom.xml" -B -P bouncycastle -Dtest=CrossProfileTest \
  -Dcross.dir="$audit/native-kem" -Dcross.control="$PWD/vectors/santuario/ml-kem-768.xml" test
```

XML-Security-C on macOS (adjust dependency prefixes for other platforms):

```sh
curl -fsSL https://shibboleth.net/downloads/xml-security-c/3.0.0/xml-security-c-3.0.0.tar.gz -o "$audit/shibboleth.tar.gz"
# Require SHA-256 5976ba9e72cbb61bd70df3f91d064ffcec8d0b3ba39c5cf4856f96f9efeb9a76 before extraction.
shasum -a 256 "$audit/shibboleth.tar.gz"
tar -xzf "$audit/shibboleth.tar.gz" -C "$audit"
(cd "$audit/xml-security-c-3.0.0" && \
  PKG_CONFIG_PATH=/opt/homebrew/opt/openssl@3.6/lib/pkgconfig:/opt/homebrew/opt/xerces-c/lib/pkgconfig \
  ./configure --disable-static && make -j4)
c++ -std=c++11 scripts/pqc_audit/shibboleth.cpp -I"$audit/xml-security-c-3.0.0" \
  -I/opt/homebrew/opt/xerces-c/include -I/opt/homebrew/opt/openssl@3.6/include \
  -L"$audit/xml-security-c-3.0.0/xsec/.libs" -L/opt/homebrew/opt/xerces-c/lib \
  -L/opt/homebrew/opt/openssl@3.6/lib -lxml-security-c -lxerces-c -lcrypto -o "$audit/shibboleth-check"
DYLD_LIBRARY_PATH="$audit/xml-security-c-3.0.0/xsec/.libs" uv run --locked python \
  -m scripts.pqc_audit.shibboleth "$audit/shibboleth-check" "$audit/fixtures"
```
