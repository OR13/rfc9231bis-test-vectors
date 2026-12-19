"""Guard the boundary between XML, URI recognition and provider evidence."""
import csv
import subprocess
import sys

from lxml import html, etree

from scripts.build_pages import ROOT, TARGETS, HEADERS, classify, URIS


def test_uri_failure_stages():
    for detail in ['unsupported private key', 'unknown key name', 'runtime unavailable']:
        assert classify(URIS['xwing'], 'rejected', detail, {})[0] == 'unknown'
    error = 'Unknown or unsupported algorithm: ' + URIS['generic']
    assert classify(URIS['generic'], 'rejected', error, {})[0] == 'rejected'
    assert classify(URIS['kem'], 'rejected', error, {URIS['kem']: True}, nested=True)[0] == 'unknown'


def test_dashboard_snapshot(tmp_path):
    subprocess.run([sys.executable, 'scripts/build_pages.py', '--output', tmp_path],
                   cwd=ROOT, check=True)
    page = html.parse(str(tmp_path/'index.html'))
    with (tmp_path/'matrix.csv').open(newline='') as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(TARGETS) * len(HEADERS)
    assert len(etree.parse(str(tmp_path/'interop.svg')).findall('.//{*}rect')) == len(rows) + 1
    for section in ('XML', 'GHC'):
        data = [r for r in rows if r['section'] == section]
        cells = page.xpath(f'//section[@id="{section.lower()}"]//td/button')
        for row, cell in zip(data, cells, strict=True):
            assert cell.get('class') == row['status']
            assert cell.get('data-uri') == row['uri']
            assert cell.get('data-detail') == row['detail']
    states = {(r['implementation'], r['profile']): r['status'] for r in rows}
    assert states['Santuario', 'Direct'] == 'listed'
    assert states['Santuario', 'Nested KEM'] == 'pass'
    assert states['libxmlsec', 'Outer URI'] == 'rejected'
    assert states['libxmlsec', 'Nested KEM'] == 'unknown'
    assert states['xml-sec', 'KEM'] == 'unknown'
    assert states['SignedXml / EncryptedXml', 'Key transport'] == 'pass'
    assert states['SignedXml / EncryptedXml', 'GCM'] == 'unknown'
    assert not any(r['status'] == 'pass' for r in rows if r['algorithm'] == 'X-Wing')
    assert not page.xpath('//section[@id="providers"]//td/button')
    verified = {r.find('th').text: [i for i, cell in enumerate(r.findall('td'))
                                    if cell.get('class') == 'pass']
                for r in page.xpath('//section[@id="providers"]//tbody/tr')}
    assert verified == {'Bouncy Castle': list(range(6)), 'OpenSSL': [0, 1, 3, 4, 5],
                        'CIRCL': [0, 1, 2], 'Noble': [0, 1, 2]}
    assert not set(verified).intersection(r['implementation'] for r in rows)
