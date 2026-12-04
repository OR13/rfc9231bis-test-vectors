// Run with dependencies installed beside this file; no algorithm registrations.
const fs = require('node:fs');
const path = require('node:path');
const { SignedXml } = require('xml-crypto');
const { DOMParser } = require('@xmldom/xmldom');
const dir = process.argv[2];
const rows = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json')));
function verify(id, tampered = false) {
  const xml = fs.readFileSync(path.join(dir, id + (tampered ? '-tampered' : '') + '.xml'), 'utf8');
  const verifier = new SignedXml({publicCert: fs.readFileSync(path.join(dir, id + '.pem')), getCertFromKeyInfo: () => null});
  verifier.loadSignature(new DOMParser().parseFromString(xml, 'text/xml').getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature')[0]);
  return verifier.checkSignature(xml);
}
if (!verify('rsa-control')) throw Error('classical control failed');
try { if (verify('rsa-control', true)) throw Error('ACCEPTED TAMPERING'); }
catch (e) { if (e.message === 'ACCEPTED TAMPERING') throw e; }
const results = rows.map(row => {
  try { return {...row, result: verify(row.id) ? 'verified' : 'verification-failed'}; }
  catch (e) { return {...row, result: /signature algorithm .*not supported/i.test(e.message) ? 'unsupported' : 'error', diagnostic: e.message}; }
});
console.log(JSON.stringify({runtime: process.version, openssl: process.versions.openssl, library: require('xml-crypto/package.json').version, classical_tampering_rejected: true, results}, null, 2));
