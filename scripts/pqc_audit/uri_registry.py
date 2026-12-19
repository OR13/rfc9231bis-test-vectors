"""Look up exact identifiers in unmodified XML registries. No key operations."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / '.interop'
PQ = 'http://www.w3.org/2026/08/xmldsig-more#'
GHC = 'http://www.w3.org/2010/xmlsec-ghc#'
URIS = {
    'dsa': PQ + 'ml-dsa-65',
    'kem': PQ + 'ml-kem-768',
    'xwing': PQ + 'x-wing',
    'rsa': 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    'oaep': 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',
    'aes': 'http://www.w3.org/2009/xmlenc11#aes256-gcm',
    'generic': GHC + 'generic-hybrid',
    'rsaes': GHC + 'rsaes-kem',
    'ecies': GHC + 'ecies-kem',
}


def native(directory, suffix):
    # Separate process keeps the Python binding's bundled libxmlsec out of this lookup.
    core = C.CDLL(str(directory / ('.libs/libxmlsec1' + suffix)))
    backend = C.CDLL(str(directory / ('openssl/.libs/libxmlsec1-openssl' + suffix)))
    if core.xmlSecInit() < 0 or backend.xmlSecOpenSSLInit() < 0:
        raise RuntimeError('libxmlsec initialization failed')
    core.xmlSecTransformIdsGet.restype = C.c_void_p
    registry = core.xmlSecTransformIdsGet()
    find = core.xmlSecTransformIdListFindByHref
    find.argtypes = [C.c_void_p, C.c_char_p, C.c_uint]
    find.restype = C.c_void_p
    for uri in URIS.values():
        if find(registry, uri.encode(), 0xffff):  # xmlSecTransformUsageAny
            print(uri)


def main():
    import xmlsec
    live = json.loads((ROOT/'docs/pqc-exchanges.json').read_text())['live_exchanges']
    java = BUILD/'pqc-audit/santuario-main'
    commit = subprocess.check_output(['git','rev-parse','HEAD'], cwd=java, text=True).strip()
    if commit != live['santuario-provenance']['commit']:
        raise ValueError('Santuario build differs from exchange report')
    java_uris = subprocess.check_output(['java', '-cp', java/'target/classes',
                                         Path(__file__).with_name('UriRegistry.java'), *URIS.values()],
                                        text=True).splitlines()
    directory = BUILD/'build-kem/src'
    suffix = '.dylib' if sys.platform == 'darwin' else '.so'
    env = dict(os.environ)
    env['DYLD_LIBRARY_PATH' if sys.platform == 'darwin' else 'LD_LIBRARY_PATH'] = str(directory/'.libs')
    native_uris = subprocess.check_output([sys.executable, __file__, str(directory), suffix],
                                          env=env, text=True).splitlines()
    python_uris = {getattr(getattr(xmlsec.Transform, k), 'href', None) for k in dir(xmlsec.Transform)}
    hashes = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in
              (directory/('.libs/libxmlsec1'+suffix), directory/('openssl/.libs/libxmlsec1-openssl'+suffix))}
    registries = {'santuario':java_uris, 'libxmlsec':native_uris, 'python-xmlsec':python_uris}
    results = {}
    for name, values in registries.items():
        if URIS['rsa'] not in values or URIS['oaep'] not in values:
            raise ValueError(f'{name} registry missing RSA controls')
        results[name] = {uri: uri in values for uri in URIS.values()}
    report = dict(santuario_commit=commit, native_sha256=hashes, python_xmlsec=xmlsec.__version__,
                  bound_libxmlsec=xmlsec.get_libxmlsec_version(), results=results)
    (ROOT/'docs/uri-registry.json').write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    if len(sys.argv) == 3:
        native(Path(sys.argv[1]), sys.argv[2])
    else:
        main()
