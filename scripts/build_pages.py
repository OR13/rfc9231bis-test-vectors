"""Build a dependency-free Pages dashboard from the recorded live exchange report."""
import argparse
import sys
import csv
import html
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.pqc_audit.uri_registry import URIS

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


HEADERS = {
    'dsa': ('ML-DSA-65', 'No context'), 'kem': ('ML-KEM-768', 'Direct'),
    'xwing': ('X-Wing', 'KEM'), 'rsa': ('RSA', 'SHA-256'),
    'oaep': ('RSA-OAEP', 'Key transport'), 'aes': ('AES-256', 'GCM'),
    'generic': ('Generic hybrid', 'Outer URI'), 'nested': ('ML-KEM-768', 'Nested KEM'),
    'rsaes': ('RSAES-KEM', 'KEM URI'), 'ecies': ('ECIES-KEM', 'KEM URI'),
}
GROUPS = {'XML': ('dsa', 'kem', 'xwing', 'rsa', 'oaep', 'aes'),
          'GHC': ('generic', 'nested', 'rsaes', 'ecies')}
STATES = {
    'pass': ('Works', '#036047', '#c5f0df'),
    'listed': ('Listed', '#214bc3', '#dee9ff'),
    'rejected': ('Rejected', '#92421f', '#f9e7db'),
    'absent': ('Unlisted', '#75421e', '#fbefde'),
    'unknown': ('Unknown', '#52637c', '#edf1f7'),
    'untested': ('Untested', '#52637c', '#f6f8fb'),
    'na': ('No API', '#52637c', '#ffffff'),
}


def classify(uri, result, detail, registry, *, nested=False):
    """Never infer a URI rejection from a key, runtime or outer profile failure."""
    if result == 'na':
        return 'na', 'SignXML has no XML Encryption API.'
    if result in ('verified', 'decrypted', 'bidirectional'):
        return 'pass', detail
    if result not in ('rejected', 'unsupported', 'untested'):
        raise ValueError(result)
    explicit = uri in detail and any(s in detail.lower() for s in (
        'unknown signature method', 'not supported', 'unsupported algorithm',
        'not implemented', 'xmlsectransformidlistfindbyhref', 'rejected the uri'))
    if explicit:
        return 'rejected', detail
    if not nested and uri in registry:
        if registry[uri]:
            return 'listed', 'URI registered. This operation did not succeed. ' + detail
        return 'absent', 'Missing from the exposed XML registry. ' + detail
    if result == 'untested':
        return 'untested', detail
    return 'unknown', 'The result does not establish URI recognition. ' + detail


def observations(report, probes, ghc, registries):
    for target, name, build in TARGETS:
        registry = registries.get(target, {})
        cells = {}
        signature = 'control-rsa-sha256' if target == 'santuario' else 'rsa-control'
        cases = dict(zip(('dsa','kem','generic'), COLS, strict=True))
        cases.update(rsa=('signatures', signature), aes=('encryption','rsa-gcm'))
        for key, args in cases.items():
            row = case(report, target, *args)
            detail = row.get('diagnostic') or ('Signature verified.' if args[0] == 'signatures'
                                               else 'Recovered the expected plaintext.')
            if key == 'kem' and target == 'santuario':
                detail = 'ML-KEM-768 worked inside GHC. The direct message failed. ' + detail
            if key == 'aes':
                detail = 'RSA-OAEP with AES-256-GCM. ' + detail
            if key == 'generic' and row['result'] == 'decrypted':
                detail = 'Generic Hybrid Cipher with ML-KEM-768 decrypted. ' + detail
            cells[key] = classify(URIS[key], row['result'], detail, registry)
            if key == 'generic':
                cells['nested'] = classify(URIS['kem'], row['result'],
                    'ML-KEM inside generic-hybrid. ' + detail, registry, nested=True)
            if key == 'aes':
                transport = row
                if row['result'] not in ('decrypted','na'):
                    transport = case(report, target, 'encryption', 'rsa-cbc')
                mode = 'GCM' if transport is row else 'CBC'
                cells['oaep'] = classify(URIS['oaep'], transport['result'],
                    f'RSA-OAEP key transport with AES-256-{mode}. ' +
                    (transport.get('diagnostic') or ''), registry)
        for key in ('xwing','rsaes','ecies'):
            uri = URIS[key]
            if target == 'signxml':
                cells[key] = ('na', 'SignXML has no XML Encryption API.')
            elif target == 'santuario':
                outcome = probes[target]['result'] if key == 'xwing' else ghc['uris'][uri]
                if outcome != 'rejected':
                    raise ValueError('Review changed Santuario URI check for ' + uri)
                cells[key] = ('rejected', 'Santuario rejected the URI in its GHC validator. No decryption attempted.')
            elif key == 'xwing' and target in probes:
                probe = probes[target]
                cells[key] = classify(uri, probe['result'], probe['diagnostic'], registry)
            else:
                cells[key] = classify(uri, 'untested', 'No message test recorded.', registry)
        yield name, build, {k: cells[k] for k in HEADERS}


def primitive_table(providers, passing):
    openssl = json.loads((ROOT/'docs/openssl-verification.json').read_text())
    tested = {v['id'] for v in openssl['primitive_results'] if v['result'] == 'pass'}
    evidence = {name: set(v['passed']) for name, v in providers.items()}
    evidence['OpenSSL'] = tested
    if 'Bouncy Castle' in passing:
        evidence['Bouncy Castle'] = {f'x-wing-{i}' for i in (1,2,3)}
    tests = [{'ml-dsa-65-empty'}, {'ml-kem-768'}, {f'x-wing-{i}' for i in (1,2,3)},
             {'rsa-sha256'}, {'rsa-oaep'}, {'aes256-gcm'}]
    rows = []
    for name, passed in evidence.items():
        cells = ''.join('<td class="pass">Verified</td>' if ids <= passed
                        else '<td aria-label="No result">—</td>' for ids in tests)
        rows.append(f'<tr><th scope="row">{html.escape(name)}</th>{cells}</tr>')
    return ''.join(rows)


def render(rows, date):
    headers, body = {}, {}
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="1440" height="1330" viewBox="0 0 1440 1330">',
           '<title>XML URI checks and Generic Hybrid Cipher</title>',
           '<rect width="100%" height="100%" fill="white"/>',
           '<g font-family="system-ui,sans-serif" fill="#142744" font-size="15">',
           f'<text x="26" y="38" font-size="25" font-weight="700">XML URI evidence · {date}</text>',
           '<text x="26" y="65">Works = successful XML operation. Listed / Unlisted = registry lookup. Unknown = inconclusive. Rejected = explicit URI rejection.</text>']
    for group, columns in GROUPS.items():
        start = 104 if group == 'XML' else 706
        width = 1080 // len(columns)
        svg.append(f'<text x="26" y="{start}" font-size="20" font-weight="700">{group} checks</text>')
        titles, lines = [], []
        for j, key in enumerate(columns):
            alg, profile = HEADERS[key]
            count = sum(cells[key][0] == 'pass' for _, _, cells in rows)
            total = f'{count} passed' if count else 'No pass'
            titles.append(f'<th scope="col">{alg}<small>{profile}</small><b>{total}</b></th>')
            x = 334 + (j + 0.5)*width
            for y, text in [(0, alg), (20, profile), (41, total)]:
                svg.append(f'<text x="{x}" y="{start+y}" text-anchor="middle">{text}</text>')
        for i, (name, build, cells) in enumerate(rows):
            y = start + 70 + i*42
            svg.append(f'<text x="26" y="{y+5}">{html.escape(name)}</text>')
            parts = [f'<tr><th scope="row">{html.escape(name)} <small>{html.escape(build)}</small></th>']
            for j, key in enumerate(columns):
                status, detail = cells[key]
                label, ink, fill = STATES[status]
                title = html.escape(f'{name} · {" ".join(HEADERS[key])} · {label}', quote=True)
                uri = URIS['kem' if key == 'nested' else key]
                parts.append(f'<td><button class="{status}" aria-label="{title}" title="{title}" '
                             f'data-uri="{uri}" data-detail="{html.escape(detail, quote=True)}">{label}</button></td>')
                x = 334 + j*width
                svg.append(f'<rect x="{x}" y="{y-17}" width="{width-6}" height="35" rx="5" fill="{fill}"/>'
                           f'<text x="{x+width/2-3}" y="{y+5}" fill="{ink}" text-anchor="middle">{label}</text>')
            lines.append(''.join(parts) + '</tr>')
        headers[group], body[group] = ''.join(titles), '\n'.join(lines)
    svg.append('<text x="26" y="1295">No confirmed GHC or X-Wing XML pair. Primitive checks are separate.</text></g></svg>')
    return headers, body, '\n'.join(svg)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / '.interop/pages')
    out = parser.parse_args().output
    out.mkdir(parents=True, exist_ok=True)
    for source, dest in [('pqc-exchanges', 'evidence'), ('provider-checks', 'providers'), ('xwing-xml', 'xwing-xml'), ('classical-ghc', 'classical-ghc'), ('uri-registry', 'uri-registry')]:
        shutil.copyfile(ROOT/'docs'/f'{source}.json', out/f'{dest}.json')
    data = json.loads((out/'evidence.json').read_text())
    report = data['live_exchanges']
    probes = json.loads((out/'xwing-xml.json').read_text())['results']
    ghc_probe = json.loads((out/'classical-ghc.json').read_text())
    if ghc_probe['santuario_commit'] != report['santuario-provenance']['commit']:
        raise ValueError('GHC probe and exchange builds differ')
    registry = json.loads((out/'uri-registry.json').read_text())
    python = report['python-signatures']
    if (registry['santuario_commit'] != ghc_probe['santuario_commit']
            or registry['python_xmlsec'] != python['xmlsec']
            or registry['bound_libxmlsec'] != python['libxmlsec']):
        raise ValueError('Registry and XML evidence versions differ')
    rows = list(observations(report, probes, ghc_probe, registry['results']))
    headers, table, svg = render(rows, data['date'])
    with (out/'matrix.csv').open('w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(['section','implementation','build','algorithm','profile','uri','status','detail'])
        for name, build, cells in rows:
            for key, (status, detail) in cells.items():
                alg, profile = HEADERS[key]
                writer.writerow(['GHC' if key in GROUPS['GHC'] else 'XML', name, build, alg, profile,
                                 URIS['kem' if key == 'nested' else key], status, detail])
    providers = json.loads((out/'providers.json').read_text())['providers']
    expected = {f'x-wing-{i}' for i in (1, 2, 3)}
    passing = [name for name, row in providers.items() if expected <= set(row['passed'])]
    if {v['id'] for v in report['xwing']['results'] if v['known_answer'] and v['java_to_python']} == expected:
        passing.insert(0, 'Bouncy Castle')
    # Keep the snapshot narrative consistent with the native exchange evidence.
    signatures = {r['id'] for r in report['santuario-signatures']['results']
                  if r['result'] == 'bidirectional' and r['forward'] == 'SignXML produces; Santuario verifies'
                  and r['reverse'] == 'Santuario produces; SignXML verifies'}
    direct = {(r['parameter'], r['producer'], r['consumer'])
              for r in report['native-kem-pair']['results'] if r['result'] == 'decrypted'}
    if not ({f'ml-dsa-{level}-empty' for level in (44, 65, 87)} <= signatures
            and {(size, a, b) for size in (512, 768, 1024)
                 for a, b in [('libxmlsec', 'rust'), ('rust', 'libxmlsec')]} <= direct):
        raise ValueError('Missing native two-way evidence. Review the XML pair summaries.')
    ghc = [name for name, _, cells in rows if cells['nested'][0] == 'pass']
    key_errors = {'libxmlsec': 'unsupported private key algorithm',
                  'xml-sec': 'unsupported private key',
                  'bergshamra': 'unable to auto-detect key format'}
    sizes = {v['parameter'] for v in report['santuario-kem-parameters']['results']
             if v['result'] == 'bidirectional'}
    if (ghc != ['Santuario'] or sizes != {512, 768, 1024}
            or sorted(passing) != ['Bouncy Castle', 'CIRCL', 'Noble']
            or set(probes) != set(key_errors) | {'santuario'}
            or any(row['result'] != 'rejected' for row in probes.values())
            or any(msg not in probes[name]['diagnostic'] for name, msg in key_errors.items())
            or 'rejected the X-Wing URI' not in probes['santuario']['diagnostic']):
        raise ValueError('Review GHC and X-Wing summaries in site/index.html and interop.svg')
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    template = (ROOT/'site/index.html').read_text()
    for key, value in dict(HEADERS=headers['XML'], ROWS=table['XML'],
                           GHC_HEADERS=headers['GHC'], GHC_ROWS=table['GHC'],
                           PRIMITIVES=primitive_table(providers, passing), DATE=data['date'], REVISION=revision,
                           REPO=REPO).items():
        template = template.replace('{{'+key+'}}', value)
    assert '{{' not in template
    (out/'index.html').write_text(template)
    (out/'interop.svg').write_text(svg)
    (out/'.nojekyll').touch()


if __name__ == '__main__':
    main()
