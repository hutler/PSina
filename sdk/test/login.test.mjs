import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {test} from 'node:test';
import {exportJWK,generateKeyPair,SignJWT} from 'jose';
import {connect} from '../src/oidc.mjs';
import {createClient} from '../src/index.mjs';

const random=()=>randomBytes(32).toString('base64url');
const issuer='https://accounts.example.test',redirectUri='https://manual.example.test/callback';
const metadata={issuer,authorization_endpoint:issuer+'/oidc/authorize',token_endpoint:issuer+'/oidc/token',
  userinfo_endpoint:issuer+'/oidc/userinfo',revocation_endpoint:issuer+'/oidc/revoke',jwks_uri:issuer+'/oidc/jwks',
  response_types_supported:['code'],grant_types_supported:['authorization_code'],response_modes_supported:['query'],
  scopes_supported:['openid'],subject_types_supported:['public'],acr_values_supported:['urn:psina:mfa'],
  authorization_response_iss_parameter_supported:true,backchannel_logout_supported:true,
  backchannel_logout_session_supported:true,id_token_signing_alg_values_supported:['EdDSA'],
  code_challenge_methods_supported:['S256'],token_endpoint_auth_methods_supported:['client_secret_basic']};

async function signer(){
  const {publicKey,privateKey}=await generateKeyPair('EdDSA',{crv:'Ed25519'});
  const jwk=await exportJWK(publicKey);
  const kid=createHash('sha256').update(Buffer.from(jwk.x,'base64url')).digest('hex');
  return {key:{...jwk,kid,alg:'EdDSA',use:'sig'},jwt:(payload,typ='JWT')=>
    new SignJWT(payload).setProtectedHeader({kid,typ,alg:'EdDSA'}).sign(privateKey)};
}

test('login-only profile: no adapter, no unsigned response, Basic + S256, identity, rollover and logout',async()=>{
  const clientId=random(),clientSecret=random(),accessToken=random(),code=random();
  const options={issuer,redirectUri,clientId,clientSecret};
  await assert.rejects(createClient({...options,clientSecret:undefined}),/^Error: oidc_denied$/);
  const one=await signer(),two=await signer();
  let keys=[one.key],token,challenge,revoked=false;
  const basic='Basic '+Buffer.from(clientId+':'+clientSecret).toString('base64');
  const transport=async(url,{form,authorization})=>{
    if(url.endsWith('/openid-configuration'))return metadata;
    if(url===metadata.jwks_uri)return {keys};
    if(url===metadata.userinfo_endpoint && !revoked && authorization==='Bearer '+accessToken)return {sub:'anna'};
    if(authorization===basic && url===metadata.token_endpoint && form.get('code')===code &&
       form.get('redirect_uri')===redirectUri &&
       createHash('sha256').update(form.get('code_verifier')).digest('base64url')===challenge)
      return {id_token:token,token_type:'Bearer',scope:'openid',access_token:accessToken,expires_in:300};
    if(authorization===basic && url===metadata.revocation_endpoint && form.get('token')===accessToken){
      revoked=true;
      return;
    }
    throw Error('vendor_error_'+clientSecret);
  };
  await assert.rejects(connect(options,async()=>({...metadata,issuer:'https://other.invalid'})),/oidc_denied/);
  const rp=await connect(options,transport);
  const attempt=await rp.start();
  challenge=new URL(attempt.url).searchParams.get('code_challenge');
  const now=Math.floor(Date.now()/1000)-1;
  const identity={iss:issuer,aud:clientId,sub:'anna',iat:now,exp:now+300,sid:randomUUID()};
  const claims={...identity,nbf:now,auth_time:now,acr:'urn:psina:mfa',amr:['pwd','otp'],nonce:attempt.nonce,azp:clientId};
  token=await one.jwt(claims);
  const callback=redirectUri+'?'+new URLSearchParams({iss:issuer,state:attempt.state,code});
  await assert.rejects(rp.finish(attempt,callback+'&state='+random()),/oidc_denied/);
  const result=await rp.finish(attempt,callback);
  assert.ok(result.claims.sub==='anna' && result.accessToken===accessToken);
  assert.equal((await rp.userinfo(accessToken)).sub,'anna');
  await assert.rejects(rp.finish(attempt,callback));
  for(const delta of [{aud:random()},{azp:random()},{iss:'https://else.invalid'},{nonce:random()},
    {auth_time:now-86400},{amr:['pwd']},{exp:now}]){
    const jwt=await one.jwt({...claims,...delta});
    await assert.rejects(rp.verifyId(jwt,attempt.nonce),/^Error: oidc_denied$/);
  }
  keys=[two.key];
  await assert.rejects(rp.verifyId(token,attempt.nonce));
  assert.equal((await rp.verifyId(await two.jwt(claims),attempt.nonce)).sub,'anna');
  const logout={...identity,jti:randomUUID(),events:{'http://schemas.openid.net/event/backchannel-logout':{}}};
  const notice=await two.jwt(logout,'logout+jwt');
  assert.equal((await rp.verifyLogout(notice)).duplicate,false);
  assert.equal((await rp.verifyLogout(notice)).duplicate,true);
  await assert.rejects(rp.verifyLogout(await two.jwt({...logout,sid:randomUUID()},'logout+jwt')));
  await assert.rejects(rp.verifyLogout(await two.jwt(claims)));
  await rp.revoke(accessToken);
  await assert.rejects(rp.userinfo(accessToken),/^Error: oidc_denied$/);
});
