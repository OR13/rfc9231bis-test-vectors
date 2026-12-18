# Contributing interoperability tests

Human contributors and AI coding agents are welcome. Submit pull requests to
[`OR13/rfc9231bis-test-vectors`](https://github.com/OR13/rfc9231bis-test-vectors)
against `main`. A useful contribution adds reproducible evidence for a specific
implementation, parameter set, context, or producer/consumer direction.

## Measure existing implementations

Use the public XML APIs of independently maintained implementations. Keep
cryptography and wire formats in those libraries. Do not add cryptographic
implementations, invent profiles, register missing algorithms in the harness,
or translate one library's output to make another accept it. Record the gap.

Count an exchange only when one library produces a complete XML message and
a different library consumes it unchanged. Record each direction separately.
Report fixture acceptance, key import, URI recognition and primitive checks
as diagnostics. They cannot establish a working XML pair.

## Start with the evidence

Read [the live exchange report](docs/pqc-exchanges.md),
[the initial capability audit](docs/pqc-interop-audit.md), and the
[open issues](https://github.com/OR13/rfc9231bis-test-vectors/issues). Reuse an
existing tracking issue when it fits. State which library/version, algorithm,
wire profile and direction your change tests. Unsupported results are useful
contributions when the classical control succeeds and the rejection is specific.

Create a branch from current `main` in your clone or fork:

```sh
git switch main
git pull --ff-only
git switch -c interop/library-profile
uv sync --locked
```

AI agents should inspect repository instructions and the existing adapters
before editing. Use credentials and repository permissions provided by your
operator. If you cannot run a required external runtime, say so in the PR;
do not invent execution results or turn unavailable tools into passing tests.

## Add a real exchange

The main entry point is
[`tests/test_cross_stack_exchanges.py`](tests/test_cross_stack_exchanges.py).
Adapters and fixture preparation live in [`scripts/pqc_audit/`](scripts/pqc_audit/).
Pinned manifests and lockfiles live in [`references/pqc-audit/`](references/pqc-audit/).

1. Pin the implementation commit or released version and its dependencies.
   Record the runtime, crypto provider and operating system. Document build
   commands and any upstream PR or experimental patch being tested.
2. Add a thin adapter using the library's own XML verification or encryption
   API. Feed it actual PQ keys and complete XML messages. A primitive-only test
   or an unsupported-URI probe with an RSA key is not PQ XML interoperability.
3. Establish a successful classical control before interpreting PQ failures.
   For signatures, validate the referenced payload as well as the signature.
   For encryption, compare the recovered plaintext exactly.
4. Test both producer/consumer directions when claiming bidirectional interop.
   Keep ML-DSA parameter sets and absent/nonempty contexts explicit. Keep direct
   ML-KEM and GHC/HKDF/AES Key Wrap profiles distinct; do not rewrite algorithm
   URIs or ciphertexts to manufacture a pass.
5. Add meaningful negatives: changed payload/signature and wrong verification
   key; wrong recipient, changed encapsulation and GCM tag for encryption, plus
   changed wrapped key where applicable. Check that rejected authenticated
   decryption does not emit plaintext when the API exposes output.
6. Register the target, report rows and cases in the live suite. Use narrowly
   matched expected failures for demonstrated capability gaps. Crashes, missing
   prerequisites, failed controls and unfamiliar errors must fail when the
   suite is enabled. New support should become a passing case.

Use only synthetic, public test keys and payloads. Keep downloaded dependencies,
builds and scratch output under ignored `.interop/`. Do not include credentials,
production keys, local environments or vendored build trees in a PR. Distinguish
unmodified library results from experimental-provider or patched-library results.

## Run and record

Follow [the provisioning and runtime instructions](docs/pqc-exchanges.md#run-the-suite)
before running external tests. In particular, select matching OpenSSL CLI and
libcrypto versions; do not assume the ambient provider supports PQ algorithms.
With those environment variables set:

```sh
uv run --locked pytest -q
PQC_EXCHANGE_RUN=1 uv run --locked pytest -q tests/test_cross_stack_exchanges.py -rx
# For changes affecting shared fixtures or crypto behavior, also run:
PQC_EXCHANGE_RUN=1 uv run --locked pytest -q
git diff --check
```

The first command does not enable the live suite. Its skips are not evidence of
external interoperability. The live run writes `live-exchanges.json` under
`PQC_AUDIT_HOME` (default `.interop/pqc-audit`); `PQC_EXCHANGE_REPORT` overrides
that output path.

When updating the published snapshot, reconcile that output into
[`docs/pqc-exchanges.json`](docs/pqc-exchanges.json), preserving its envelope of
date, scope, provenance, validation and `live_exchanges`. Record exact commands,
versions, fixture hashes, test counts and diagnostics. Do not relabel old results
as a new run or silently combine runs from different environments. Describe
remaining gaps in [`docs/pqc-exchanges.md`](docs/pqc-exchanges.md).

If the change affects the dashboard, update the target mapping and SVG layout
in [`scripts/build_pages.py`](scripts/build_pages.py) and the narrative/counts in
[`site/index.html`](site/index.html). Adding a row requires checking the SVG's
height and footer placement. Build with `python3 scripts/build_pages.py`, verify
that every cell agrees with the evidence, and check the rendered chart and links.
See [the dashboard guide](site/README.md). Publish only with maintainer
authorization; a contribution PR should contain source changes, not a push to
`gh-pages`.

## Open the pull request

Commit the focused changes and push your branch to your writable remote. Open
a PR against this repository's `main` using GitHub or the CLI. For a fork, supply
your actual GitHub username and branch for `--head`:

```sh
git push -u origin interop/library-profile
gh pr create --repo OR13/rfc9231bis-test-vectors --base main \
  --head YOUR_GITHUB_USER:interop/library-profile \
  --title "Test LIBRARY ML-DSA / ML-KEM interoperability" \
  --body-file /path/to/pr-description.md
```

Write the PR description before running that command. Include:

- The issue addressed, implementation/version and concrete coverage added.
- Producer, consumer, parameter/context and encryption profile for each claim.
- Reproduction commands and exact pass, skip and expected-failure counts.
- Negative checks and independent verification performed.
- Any unrun checks, platform constraints, patches and unresolved capabilities.
- Evidence/report changes and a chart preview if the dashboard changes.

AI-authored PRs must meet the same evidence standard as human-authored ones.
Review the diff before submission. Avoid claiming complete SAML login security,
quantum-resistant metadata/PKI or deployed-user coverage from synthetic XML
tests. Link a tracking issue without closing it unless its acceptance criteria
are actually satisfied. Respond to review with focused commits and rerun the
checks affected by your revisions.
