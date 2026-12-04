// Actual ciphertext + actual recipient keys through stock xml-encryption.
const fs=require('node:fs'), path=require('node:path'), {promisify}=require('node:util');
const decrypt=promisify(require('xml-encryption').decrypt);
const dir=process.argv[2], read=name=>fs.readFileSync(path.join(dir,name),'utf8');
async function consume(row,file=row.file,key=row.key) {
  return decrypt(read(file),{key:read(key),disallowDecryptionWithInsecureAlgorithm:false,warnInsecureAlgorithm:false});
}
(async()=>{
  const results=[];
  for(const row of JSON.parse(read('encryption-manifest.json'))) {
    const result={id:row.id,operation:'decrypt',actual_pq_key:row.id.startsWith('ml-kem')};
    let plaintext;
    try {plaintext=await consume(row);}
    catch(e) {result.result='rejected';result.diagnostic=e.message;results.push(result);continue;}
    if(plaintext!==row.plaintext)throw Error('wrong plaintext: '+row.id);
    for(const [file,key] of [[row.file,row.wrong_key],...(row.tampered?[[row.tampered,row.key]]:[])]) {
      let rejected=false;try{await consume(row,file,key);}catch(e){rejected=true;}
      if(!rejected)throw Error('accepted negative: '+row.id);
    }
    results.push({...result,result:'decrypted',wrong_key_rejected:true,tampered_rejected:!!row.tampered});
  }
  if(!results.some(r=>r.id==='rsa-gcm'&&r.result==='decrypted'))throw Error('classical control failed');
  console.log(JSON.stringify({library:'xml-encryption',version:require('xml-encryption/package.json').version,results},null,2));
})().catch(e=>{console.error(e);process.exit(1)});
