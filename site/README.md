# GitHub Pages interop dashboard

The page, CSV and downloadable SVG chart are generated from
`docs/pqc-exchanges.json`, `docs/xwing-xml.json`, `docs/classical-ghc.json`, `docs/uri-registry.json`, `docs/openssl-verification.json` and `docs/provider-checks.json`. Matrix statuses come from the recorded case results;
the explanatory prose in `site/index.html` describes that snapshot. Counts include successful XML operations only. Registry matches, URI rejections, inconclusive diagnostics and primitive results are separate. The GHC section distinguishes outer and nested identifiers. Update the prose and parameter
coverage when recording a new test run.

Build with Python's standard library:

```sh
python3 scripts/build_pages.py
python3 -m http.server 8765 --directory .interop/pages
```

Open http://localhost:8765. The build contains `index.html`, `interop.svg`,
`evidence.json`, `providers.json`, `matrix.csv`, `xwing-xml.json`, `classical-ghc.json`, `uri-registry.json` and `.nojekyll`. It has no external runtime dependencies.
Source links point to the checkout's exact HEAD commit, so commit source changes
before building a release.

The public site is https://or13.github.io/rfc9231bis-test-vectors/.
GitHub Pages serves the root of the dedicated `gh-pages` branch. To update it
after committing and pushing the source:

```sh
python3 scripts/build_pages.py
git fetch origin gh-pages
git worktree add .interop/pages-publish gh-pages
cp .interop/pages/index.html .interop/pages/interop.svg .interop/pages/evidence.json .interop/pages/providers.json .interop/pages/xwing-xml.json .interop/pages/classical-ghc.json .interop/pages/uri-registry.json .interop/pages/matrix.csv .interop/pages/.nojekyll .interop/pages-publish/
git -C .interop/pages-publish add index.html interop.svg evidence.json providers.json xwing-xml.json classical-ghc.json uri-registry.json matrix.csv .nojekyll
git -C .interop/pages-publish commit -m "Update interop dashboard"
git -C .interop/pages-publish push origin gh-pages
git worktree remove .interop/pages-publish
```

GitHub runs the Pages deployment after the branch push. Check the Pages build
and published URL before announcing an update. Publishing does not merge the
source branch or close capability issues.
