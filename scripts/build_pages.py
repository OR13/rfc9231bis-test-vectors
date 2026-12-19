"""Build a dependency-free Pages dashboard from the recorded live exchange report."""
import argparse
import csv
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


HEADERS = [('ML-DSA', '65 · no context'), ('ML-KEM', '768 · direct'),
           ('ML-KEM', '768 · GHC'), ('X-Wing', 'Key or URI'),
           ('RSA', 'SHA-256'), ('RSA-OAEP', 'AES-256-GCM'), ('RSAES-KEM', 'GHC · URI only')]
STATES = {'pass': ('Pass', '✓', '#036047', '#c5f0df'),
          'blocked': ('Blocked', '×', '#92421f', '#f9e7db'),
          'untested': ('Untested', '?', '#52637c', '#edf1f7'),
          'na': ('No API', '–', '#52637c', '#ffffff')}


def observations(report, probes, ghc):
    for target, name, build in TARGETS:
        cells = []
        signature_id = 'control-rsa-sha256' if target == 'santuario' else 'rsa-control'
        for operation, cid in COLS + [('signatures', signature_id), ('encryption', 'rsa-gcm')]:
            row = case(report, target, operation, cid)
            result = row['result']
            if result in ('verified', 'bidirectional', 'decrypted'):
                status = 'pass'
            elif result in ('rejected', 'unsupported'):
                status = 'blocked'
            elif result == 'na':
                status = 'na'
            else:
                raise ValueError((target, cid, result))
            detail = row.get('diagnostic') or ('Signature verified.' if operation == 'signatures'
                                               else 'Recovered the expected plaintext.')
            cells.append((status, detail))
        classical = cells[3:]
        cells = cells[:3]
        if target == 'signxml':
            cells.append(('na', 'SignXML has no XML Encryption API.'))
        elif target in probes:
            probe = probes[target]
            status = {'rejected': 'blocked', 'untested': 'untested', 'decrypted': 'pass'}[probe['result']]
            cells.append((status, probe['profile'] + '. ' + probe['diagnostic']))
        else:
            cells.append(('untested', 'No X-Wing XML probe recorded for this implementation.'))
        cells.extend(classical)
        if target == 'signxml':
            cells.append(('na', 'SignXML has no XML Encryption API.'))
        elif target == 'santuario':
            uri = 'http://www.w3.org/2010/xmlsec-ghc#rsaes-kem'
            if ghc['uris'][uri] != 'rejected':
                raise ValueError('Review URI acceptance separately from decryption.')
            cells.append(('blocked', f'Santuario rejected {uri}. No decryption attempted.'))
        else:
            cells.append(('untested', 'No RSAES-KEM URI check recorded.'))
        yield name, build, cells


def render(rows, date):
    totals = []
    for i in range(len(HEADERS)):
        states = [cells[i][0] for _, _, cells in rows]
        passes = states.count('pass')
        totals.append(f'{passes}/{passes + states.count("blocked")}')
    headers, body = [], []
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="1520" height="786" viewBox="0 0 1520 786">',
           '<title>XML checks. Passes divided by probes run.</title>',
           '<rect width="100%" height="100%" fill="white"/>',
           '<g font-family="system-ui,sans-serif" fill="#142744" font-size="15">',
           f'<text x="26" y="42" font-size="25" font-weight="700">XML interoperability · {date}</text>',
           '<text x="26" y="74">Individual capability checks only. X-Wing and RSAES-KEM only check key loading or URI acceptance.</text>']
    for j, ((alg, profile), total) in enumerate(zip(HEADERS, totals)):
        headers.append(f'<th scope="col">{alg}<small>{profile}</small><b>{total}</b></th>')
        x = 422 + j*167
        for y, text in [(110, alg), (130, profile), (154, total)]:
            svg.append(f'<text x="{x}" y="{y}" text-anchor="middle">{text}</text>')
    for i, (name, build, cells) in enumerate(rows):
        y = 183 + i*45
        svg.append(f'<text x="26" y="{y+5}">{html.escape(name)}</text>')
        parts = [f'<tr><th scope="row">{html.escape(name)} <small>{html.escape(build)}</small></th>']
        for j, (status, detail) in enumerate(cells):
            label, symbol, ink, fill = STATES[status]
            title = html.escape(f'{name} · {" ".join(HEADERS[j])} · {label}', quote=True)
            parts.append(f'<td><button class="{status}" aria-label="{title}" title="{title}" '
                         f'data-detail="{html.escape(detail, quote=True)}">{symbol}</button></td>')
            x = 422 + j*167
            svg.append(f'<rect x="{x-78}" y="{y-17}" width="156" height="35" rx="5" fill="{fill}"/>'
                       f'<text x="{x}" y="{y+5}" fill="{ink}" text-anchor="middle">{label}</text>')
        body.append(''.join(parts) + '</tr>')
    svg.append('<text x="26" y="740">Two-way XML pairs: SignXML / Santuario (ML-DSA) and libxmlsec / Rust xml-sec (direct ML-KEM).</text>'
               '<text x="26" y="765">No confirmed XML pair for GHC or X-Wing. Only Santuario passed ML-KEM GHC with the test adapter.</text></g></svg>')
    return ''.join(headers), '\n'.join(body), '\n'.join(svg)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / '.interop/pages')
    out = parser.parse_args().output
    out.mkdir(parents=True, exist_ok=True)
    for source, dest in [('pqc-exchanges', 'evidence'), ('provider-checks', 'providers'), ('xwing-xml', 'xwing-xml'), ('classical-ghc', 'classical-ghc')]:
        shutil.copyfile(ROOT/'docs'/f'{source}.json', out/f'{dest}.json')
    data = json.loads((out/'evidence.json').read_text())
    report = data['live_exchanges']
    probes = json.loads((out/'xwing-xml.json').read_text())['results']
    ghc_probe = json.loads((out/'classical-ghc.json').read_text())
    if ghc_probe['santuario_commit'] != report['santuario-provenance']['commit']:
        raise ValueError('GHC probe and exchange builds differ')
    rows = list(observations(report, probes, ghc_probe))
    headers, table, svg = render(rows, data['date'])
    with (out/'matrix.csv').open('w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(['implementation', 'build', 'algorithm', 'profile', 'status', 'detail'])
        for name, build, cells in rows:
            for (alg, profile), (status, detail) in zip(HEADERS, cells, strict=True):
                writer.writerow([name, build, alg, profile, status, detail])
    providers = json.loads((out/'providers.json').read_text())['providers']
    expected = {f'x-wing-{i}' for i in (1, 2, 3)}
    passing = [name for name, row in providers.items() if expected <= set(row['passed'])]
    if {v['id'] for v in report['xwing']['results'] if v['known_answer'] and v['java_to_python']} == expected:
        passing.insert(0, 'Bouncy Castle')
    # Fail closed if the snapshot-specific narrative needs editorial review.
    signatures = {r['id'] for r in report['santuario-signatures']['results']
                  if r['result'] == 'bidirectional' and r['forward'] == 'SignXML produces; Santuario verifies'
                  and r['reverse'] == 'Santuario produces; SignXML verifies'}
    direct = {(r['parameter'], r['producer'], r['consumer'])
              for r in report['native-kem-pair']['results'] if r['result'] == 'decrypted'}
    if not ({f'ml-dsa-{level}-empty' for level in (44, 65, 87)} <= signatures
            and {(size, a, b) for size in (512, 768, 1024)
                 for a, b in [('libxmlsec', 'rust'), ('rust', 'libxmlsec')]} <= direct):
        raise ValueError('Missing native two-way evidence. Review the XML pair summaries.')
    ghc = [name for name, _, cells in rows if cells[2][0] == 'pass']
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
    for key, value in dict(HEADERS=headers, ROWS=table, DATE=data['date'], REVISION=revision,
                           REPO=REPO, PROVIDERS=html.escape(', '.join(passing))).items():
        template = template.replace('{{'+key+'}}', value)
    assert '{{' not in template
    (out/'index.html').write_text(template)
    (out/'interop.svg').write_text(svg)
    (out/'.nojekyll').touch()


if __name__ == '__main__':
    main()
