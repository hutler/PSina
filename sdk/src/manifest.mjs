import {createPublicKey, sign, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';

const schema=JSON.parse(readFileSync(new URL('../vendor/schemas/extensions/manifest.schema.json',import.meta.url)));
const fields=schema.properties.capabilities.properties;
const publisher=id=>typeof id==='string' && /^[a-z][a-z0-9_-]{0,62}$/.test(id);
const policy=new WeakSet();
export const validated=manifest=>policy.has(manifest);

// Rust rejects duplicate decoded keys and non-integer JSON representations.
// Count all lexical property names before comparing with the decoded tree:
// JSON.parse alone silently keeps only the last occurrence, even for escapes.
export function strictJSON(bytes){
  const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
  let names=0;
  for(const token of raw.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g))if(token[1])names++;
  const result=JSON.parse(raw,(_,value,context)=>{
    if(value && typeof value==='object'){
      if(!Array.isArray(value))names-=Object.keys(value).length;
      Object.freeze(value);
    }
    if(typeof value==='number' && (!Number.isSafeInteger(value)||!/^\d+$/.test(context.source)))
      throw Error('integer_required');
    return value;
  });
  if(names!==0)throw Error('duplicate');
  return result;
}

export function validateManifest(bytes){
  try{
    if(!(bytes instanceof Uint8Array) || bytes.length>65536)throw Error();
    const m=strictJSON(bytes),c=m.capabilities;
    if(Object.keys(m).length!==4 || m.schema_major!==1 || typeof m.service_type!=='string' ||
      m.service_type.length>96 || !/^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)+$/.test(m.service_type) ||
      !Number.isSafeInteger(m.revision) || m.revision<1 || c.login!=='oidc' ||
      (c.widgets && !c.activity))throw Error();
    for(const [name,list] of Object.entries(c)){
      if(name==='login')continue;
      if(!Object.hasOwn(fields,name) || !Array.isArray(list) || !list.length ||
        new Set(list).size!==list.length || !list.every(v=>fields[name].items.enum.includes(v)))throw Error();
    }
    policy.add(m);
    return m;
  }catch{throw Error('invalid_extension_manifest');}
}

export function signManifest(bytes,options){
  try{
    const {publisherId,privateKey}=options;
    if(!publisher(publisherId) || privateKey.type!=='private' || privateKey.asymmetricKeyType!=='ed25519' ||
       !(bytes instanceof Uint8Array))throw Error();
    const copy=Buffer.from(bytes);
    validateManifest(copy);
    const {x}=createPublicKey(privateKey).export({format:'jwk'});
    return Object.freeze({publisher_id:publisherId,public_key:Buffer.from(x,'base64url').toString('hex'),
      manifest:copy.toString('base64url'),signature:sign(null,copy,privateKey).toString('base64url')});
  }catch{throw Error('manifest_signing_failed');}
}

export function verifyManifest(envelope,pin){
  try{
    const {publisherId,publicKey}=pin;
    if(!publisher(publisherId) || typeof publicKey!=='string' || !/^[a-f0-9]{64}$/.test(publicKey) ||
      Object.keys(envelope).length!==4 || envelope.publisher_id!==publisherId ||
      envelope.public_key!==publicKey || typeof envelope.manifest!=='string' || envelope.manifest.length>87382 ||
      typeof envelope.signature!=='string' || envelope.signature.length!==86)throw Error();
    const payload=Buffer.from(envelope.manifest,'base64url'),sig=Buffer.from(envelope.signature,'base64url');
    const key=createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',
      x:Buffer.from(publicKey,'hex').toString('base64url')}});
    if(payload.toString('base64url')!==envelope.manifest || sig.toString('base64url')!==envelope.signature ||
      !verify(null,payload,key,sig))throw Error();
    return validateManifest(payload);
  }catch{throw Error('manifest_trust_denied');}
}
