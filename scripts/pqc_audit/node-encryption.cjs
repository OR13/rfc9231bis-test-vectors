const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');
const enc = require('xml-encryption');
const dir = process.argv[2];
const read = name => fs.readFileSync(path.join(dir, name), 'utf8');
const encrypt = promisify(enc.encrypt), decrypt = promisify(enc.decrypt);
(async () => {
  const options = {rsa_pub: read('control-public.pem'), pem: read('control.crt'),
    encryptionAlgorithm:'http://www.w3.org/2009/xmlenc11#aes256-gcm',
    keyEncryptionAlgorithm:'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p'};
  const ciphertext = await encrypt('PUBLIC encryption control', options);
  if (await decrypt(ciphertext, {key: read('control-private.pem')}) !== 'PUBLIC encryption control') throw Error('classical control failed');
  fs.writeFileSync(path.join(dir,'rsa-encryption-control.xml'),ciphertext);
  const results=[];
  for (const name of ['ml-kem-512','ml-kem-768','ml-kem-1024']) {
    const uri = 'http://www.w3.org/2026/08/xmldsig-more#'+name;
    try { await encrypt('PUBLIC encryption control', {...options,keyEncryptionAlgorithm:uri}); results.push({uri,result:'unexpected-acceptance'}); }
    catch(e) { results.push({uri,result:e.message==='encryption key algorithm not supported'?'unsupported':'error',diagnostic:e.message}); }
  }
  console.log(JSON.stringify({library:require('xml-encryption/package.json').version,runtime:process.version,
    scope:'Key transport URI dispatch with RSA control key; not actual KEM encapsulation',classical_roundtrip:true,results},null,2));
})().catch(e => {console.error(e);process.exit(1)});
