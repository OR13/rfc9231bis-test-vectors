"""Build a dependency-free Pages dashboard from the recorded live exchange report."""
import argparse
import html
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
REPO = 'https://github.com/OR13/rfc9231bis-test-vectors'
TARGETS = [
    ('santuario', 'Santuario', 'Java · merged main (pinned)'),
    ('signxml', 'SignXML', 'Python · 5.4.0'),
    ('libxmlsec', 'libxmlsec', 'C · OpenSSL PQ build'),
    ('xml-sec', 'xml-sec', 'Rust · RustCrypto'),
    ('bergshamra', 'Bergshamra', 'Rust'),
    ('python-xmlsec', 'python-xmlsec', 'Python · 1.3.18'),
    ('shibboleth', 'XML-Security-C', 'C++ · 3.0.0'),
    ('dotnet', 'SignedXml / EncryptedXml', '.NET 10 · macOS'),
    ('xmlseclibs', 'xmlseclibs', 'PHP'),
    ('simplesamlphp', 'SimpleSAMLphp xml-security', 'PHP'),
    ('node', 'xml-crypto / xml-encryption', 'Node.js'),
    ('go', 'goxmldsig / crewjam', 'Go'),
]
COLS = [('signatures', 'ml-dsa-65-empty'), ('encryption', 'ml-kem-direct'), ('encryption', 'ml-kem-ghc')]


def case(report, target, operation, case_id):
    if target == 'signxml' and operation == 'encryption':
        return {'result': 'na', 'diagnostic': 'SignXML has no XML Encryption API.'}
    prefix = {'xmlseclibs': 'php', 'simplesamlphp': 'php', 'signxml': 'python', 'python-xmlsec': 'python'}.get(target, target)
    key = 'dotnet' if target == 'dotnet' else prefix + '-' + operation
    rows = [r for r in report[key]['results'] if r['id'] == case_id]
    if prefix in ('php', 'python') and (operation == 'signatures' or prefix == 'php'):
        rows = [r for r in rows if r.get('library') == target]
    if target == 'dotnet':
        rows = [r for r in rows if r['operation'] == ('verify' if operation == 'signatures' else 'decrypt')]
    assert len(rows) == 1, (target, operation, rows)
    return rows[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / '.interop/pages')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    data = json.loads((ROOT / 'docs/pqc-exchanges.json').read_text())
    providers = ROOT / 'docs/provider-checks.json'
    results = json.loads(providers.read_text())['providers']
    assert results['CIRCL']['passed'] == results['Noble']['passed']
    shutil.copyfile(providers, args.output / 'providers.json')
    report = data['live_exchanges']
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    rows, svg_rows = [], []
    colors = {'pass': ('#d7f8e9', '#115840'), 'blocked': ('#fff0d6', '#7c4308'), 'na': ('#edf0f5', '#526078')}
    for i, (target, label, subtitle) in enumerate(TARGETS):
        cells = []
        y = 177 + i * 57
        svg_rows.append(f'<text x="32" y="{y+22}" font-size="16" font-weight="600">{html.escape(label)}</text><text x="32" y="{y+42}" font-size="13" fill="#526078">{html.escape(subtitle)}</text>')
        for j, (op, cid) in enumerate(COLS):
            r = case(report, target, op, cid)
            status = 'pass' if r['result'] in ('verified', 'bidirectional', 'decrypted') else ('na' if r['result'] == 'na' else 'blocked')
            text = {'pass': 'Verified' if op == 'signatures' else 'Decrypted', 'blocked': 'Blocked', 'na': 'No API'}[status]
            detail = r.get('diagnostic') or ('Actual signed XML verified.' if op == 'signatures' else 'Exact plaintext recovered from actual ciphertext.')
            column_label = ['ML-DSA-65', 'ML-KEM-768 direct', 'ML-KEM-768 GHC'][j]
            cells.append(f'<td><details><summary class="status {status}"><span>{column_label}</span>{text}</summary><p>{html.escape(detail)}</p></details></td>')
            bg, fg = colors[status]
            x = 350 + j * 199
            svg_rows.append(f'<rect x="{x}" y="{y+5}" width="180" height="42" rx="8" fill="{bg}"/><text x="{x+90}" y="{y+32}" text-anchor="middle" font-size="15" font-weight="600" fill="{fg}">{text}</text>')
        rows.append(f'<tr><th scope="row">{html.escape(label)}<small>{html.escape(subtitle)}</small></th>{"".join(cells)}</tr>')
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="980" height="950" viewBox="0 0 980 950" role="img" aria-labelledby="title desc">
<title id="title">ML-DSA and ML-KEM XML interoperability</title><desc id="desc">Twelve implementation results from {data['date']}. Verified and decrypted indicate successful actual-key consumption, not universal pairwise interoperability. Blocked indicates a capability or profile rejection.</desc>
<rect width="980" height="950" rx="20" fill="#fff"/><g font-family="system-ui, sans-serif" fill="#14233b">
<text x="32" y="48" font-size="14" fill="#526078">XML SECURITY / RECORDED {data['date']}</text>
<text x="32" y="91" font-size="32" font-weight="700">Post-quantum interoperability</text>
<text x="32" y="122" font-size="15">Actual keys. Complete messages. Observed capabilities on pinned builds.</text>
<text x="32" y="165" font-size="14">IMPLEMENTATION</text>
<text x="440" y="153" text-anchor="middle" font-size="16" font-weight="600">ML-DSA-65</text><text x="440" y="172" text-anchor="middle" font-size="13">Absent context</text>
<text x="639" y="153" text-anchor="middle" font-size="16" font-weight="600">ML-KEM-768</text><text x="639" y="172" text-anchor="middle" font-size="13">Direct + AES-256-GCM</text>
<text x="838" y="153" text-anchor="middle" font-size="16" font-weight="600">ML-KEM-768</text><text x="838" y="172" text-anchor="middle" font-size="13">GHC + AES-256-GCM</text>
{''.join(svg_rows)}
<text x="32" y="899" font-size="14">Blocked = key, algorithm, platform or profile rejection in this tested build.</text>
<text x="32" y="925" font-size="14">Synthetic XML tests; no end-to-end SAML or quantum-resistant PKI claim.</text></g></svg>'''
    (args.output / 'interop.svg').write_text(svg)
    template = (ROOT / 'site/index.html').read_text()
    values = {'ROWS': ''.join(rows), 'DATE': data['date'], 'REVISION': revision, 'SHORT_SHA': revision[:7], 'REPO': REPO}
    live, full = data['validation']['live_suite'], data['validation']['full_suite']
    values.update(PROVIDER_COUNT=str(len(results['CIRCL']['passed'])), IMPLEMENTATIONS=str(len(TARGETS)), LIVE_TOTAL=str(sum(live.values())),
                  LIVE_PASSED=str(live['passed']), LIVE_XFAILED=str(live['xfailed']),
                  FULL_PASSED=str(full['passed']), FULL_SKIPPED=str(full['skipped']),
                  FULL_XFAILED=str(full['xfailed']))
    for key, value in values.items():
        template = template.replace('{{' + key + '}}', value)
    assert '{{' not in template
    (args.output / 'index.html').write_text(template)
    shutil.copyfile(ROOT / 'docs/pqc-exchanges.json', args.output / 'evidence.json')
    (args.output / '.nojekyll').touch()
    print(f'Built {args.output} from {revision[:7]}')


if __name__ == '__main__':
    main()
