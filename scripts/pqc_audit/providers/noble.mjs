import { readFileSync } from 'node:fs';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';

const signatures = { 'ml-dsa-44': ml_dsa44, 'ml-dsa-65': ml_dsa65, 'ml-dsa-87': ml_dsa87 };
const kems = { 'ml-kem-512': ml_kem512, 'ml-kem-768': ml_kem768,
  'ml-kem-1024': ml_kem1024, 'x-wing': ml_kem768_x25519 };
const decode = s => Uint8Array.from(Buffer.from(s, 'base64'));
const encode = bytes => Buffer.from(bytes).toString('base64');

function run(v) {
  const ID = v.ID;
  const signer = signatures[v.Algorithm];
  if (signer) {
    const signature = decode(v.Signature);
    const verify = context => signer.verify(signature, decode(v.Message), decode(v.PK), { context });
    const Verified = verify(decode(v.Context));
    const WrongContext = verify(new TextEncoder().encode('wrong'));
    signature[0] ^= 1;
    return { ID, Verified, WrongContext, Tampered: verify(decode(v.Context)) };
  }
  const kem = kems[v.Algorithm];
  const { publicKey, secretKey } = kem.keygen(decode(v.Seed));
  const secret = kem.decapsulate(decode(v.Ciphertext), secretKey);
  const fresh = kem.encapsulate(publicKey);
  return { ID, PK: encode(publicKey), Secret: encode(secret),
    FreshCT: encode(fresh.cipherText), FreshSecret: encode(fresh.sharedSecret) };
}
console.log(JSON.stringify(JSON.parse(readFileSync(0, 'utf8')).map(run)));
