import {createClient as relyingParty} from '../vendor/examples/oidc/client.mjs';

// Keep untrusted callback URLs, decoded claims and TLS details out of errors.
const guarded=fn=>async(...args)=>{
  try{return await fn(...args);}
  catch{throw Error('oidc_denied');}
};

// Only the packaged offline conformance suite substitutes the transport.
export const connect=guarded(async(options,transport)=>{
  if(!options?.clientSecret)throw Error();
  const rp=await relyingParty(options,transport);
  return Object.freeze(Object.fromEntries(Object.entries(rp).map(([name,fn])=>[name,guarded(fn)])));
});
export const createClient=options=>connect(options);
