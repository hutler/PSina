import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {withAccounts,exchange,totp} from './account-lab.mjs';
import {createClient} from '../examples/oidc/client.mjs';

const random=()=>randomBytes(32).toString('base64url');
const ok=async result=>{
  const r=await result;
  assert.equal(r.status,200);
  return r.body;
};

await withAccounts(async ({client,db,base,ca,command,key,bootstrap,logs})=>{
  const web='https://127.0.0.2:8443';
  const register=origin=>command('oidc-client','web',origin+'/callback',origin+'/backchannel');
  const first=register(web);
  const second=register('https://127.0.0.3:8443');
  const cli=command('oidc-client','native','http://127.0.0.1/callback');
  assert(!cli.client_secret && first.client_id!==second.client_id && second.client_id!==cli.client_id);
  for (const uri of ['https://*.example.test/callback','https://user@a.example.test/callback',
    'http://example.test/callback','https://a.example.test/callback#fragment']){
    assert.throws(()=>command('oidc-client','web',uri,'https://a.example.test/backchannel'));
  }
  assert.throws(()=>command('oidc-client','native','http://localhost/callback'));
  const keys=async ()=>{
    const r=await exchange(base+'/oidc/jwks',ca,'GET');
    assert.equal(r.status,200);
    const set=JSON.parse(r.raw).keys;
    for (const k of set) assert.deepEqual(Object.keys(k).sort(),['alg','crv','kid','kty','use','x']);
    return set.map(k=>k.kid);
  };
  const [original]=await keys();
  assert(original && original===key('init').kid);
  const metadata=JSON.parse((await exchange(base+'/.well-known/openid-configuration',ca,'GET')).raw);
  assert.equal(metadata.issuer,base);
  assert.deepEqual(metadata.response_types_supported,['code']);
  assert.deepEqual(metadata.code_challenge_methods_supported,['S256']);
  assert(!metadata.registration_endpoint);
  const redirectUri=web+'/callback';
  const create=(c,redirectUri)=>createClient({issuer:base,clientId:c.client_id,clientSecret:c.client_secret,ca,redirectUri});
  const rp=await create(first,redirectUri);
  const rp2=await create(second,'https://127.0.0.3:8443/callback');
  const user=client();
  const link={studio:'tide',login:'owner',token:bootstrap('tide','owner')};
  const {seed,challenge}=await ok(user.post('setup',link));
  const password=random();
  await ok(user.post('activate',{...link,challenge,password,code:totp(seed)}));
  await ok(user.post('login',{login:link.login,password,code:totp(seed,1)}));
  const authorize=(attempt,change={})=>{
    const url=new URL(attempt.url);
    for(const [k,v] of Object.entries(change)) url.searchParams.set(k,v);
    return exchange(url,ca,'GET',{Cookie:user.cookie});
  };
  const attempt=await rp.start();
  const none=await authorize(attempt,{prompt:'none',max_age:'0'});
  assert.equal(new URL(none.headers.location).searchParams.get('error'),'login_required');
  const force=await authorize(attempt,{prompt:'login'});
  assert(force.headers.location.startsWith('/account?oidc='));
  for(const change of [{client_id:random()},{redirect_uri:redirectUri+'/'},{redirect_uri:web+'/other'},
    {scope:'openid admin'},{response_type:'token'},{code_challenge_method:'plain'},{nonce:''},{state:''}]) {
    const r=await authorize(attempt,change);
    assert(r.status===400 && !r.headers.location,'unsafe redirect or unsupported flow');
  }
  const duplicate=await exchange(attempt.url+'&client_id='+first.client_id,ca,'GET',{Cookie:user.cookie});
  assert.equal(duplicate.status,400);
  const native=await create(cli,'http://127.0.0.1:12345/callback');
  for(const uri of ['http://127.0.0.2:12345/callback','http://127.0.0.1:12345/other','http://127.0.0.1:0/callback']){
    assert.equal((await authorize(await native.start(),{redirect_uri:uri})).status,400);
  }
  console.log(JSON.stringify({discovery:true,clients:3,publicOnly:true,exactRedirect:true}));
  const callback=async attempt=>{
    const response=await authorize(attempt);
    assert.equal(response.status,303,'authorization failed');
    assert(response.headers.location.startsWith(redirectUri+'?'));
    return response.headers.location;
  };
  const url=await callback(attempt);
  const code=new URL(url).searchParams.get('code');
  const exchangeCode=(a,code,overrides={},c=first)=>exchange(base+'/oidc/token',ca,'POST',{
    'Content-Type':'application/x-www-form-urlencoded',
    Authorization:'Basic '+Buffer.from(c.client_id+':'+c.client_secret).toString('base64')
  },new URLSearchParams({code,grant_type:'authorization_code',code_verifier:a.verifier,redirect_uri:redirectUri,...overrides}).toString());
  assert.equal((await exchangeCode(attempt,code,{},second)).status,400);
  assert.equal((await exchangeCode(attempt,code,{}, {...first,client_secret:random()})).status,401);
  for(const change of [{redirect_uri:redirectUri+'/'},{code_verifier:random()},{grant_type:'password'}]){
    assert.equal((await exchangeCode(attempt,code,change)).status,400);
  }
  const result=await rp.finish(attempt,url);
  assert.equal((await exchangeCode(attempt,code)).status,400);
  assert((await rp.userinfo(result.accessToken)).sub===result.claims.sub);
  await assert.rejects(rp2.verifyId(result.idToken,attempt.nonce));
  await assert.rejects(rp.verifyId(result.idToken,random()));
  const parts=result.idToken.split('.');
  parts[2]=(parts[2][0]==='A'?'B':'A')+parts[2].slice(1);
  await assert.rejects(rp.verifyId(parts.join('.'),attempt.nonce));
  const info=value=>exchange(base+'/oidc/userinfo',ca,'GET',{Authorization:'Bearer '+value});
  assert.equal((await info(result.idToken)).status,401);
  const expired=await rp.start();
  const expiredCode=new URL(await callback(expired)).searchParams.get('code');
  const sql=(s,args)=>db.migrator.query(s,args);
  const lifetime=await sql('SELECT ceil(extract(epoch FROM expires_at-clock_timestamp()))::int AS ttl FROM psina.oidc_codes');
  assert(lifetime.rows[0].ttl<=60 && lifetime.rows[0].ttl>0);
  await sql("UPDATE psina.oidc_codes SET expires_at=clock_timestamp()-interval '1 second'");
  assert.equal((await exchangeCode(expired,expiredCode)).status,400);
  const race=await rp.start();
  const raceCode=new URL(await callback(race)).searchParams.get('code');
  const outcomes=await Promise.all([exchangeCode(race,raceCode),exchangeCode(race,raceCode)]);
  assert.deepEqual(outcomes.map(r=>r.status).sort(),[200,400]);
  const interrupted=await rp.start();
  const interruptedCode=new URL(await callback(interrupted)).searchParams.get('code');
  console.log(JSON.stringify({pkce:true,codeRace:[200,400],expiredDenied:true,foreignDenied:true,
    badSignatureDenied:true,badAudienceDenied:true,badNonceDenied:true,idAsApiDenied:true}));

  const next=key('stage').kid;
  assert.deepEqual((await keys()).sort(),[original,next].sort());
  assert.throws(()=>key('activate',next));
  await sql("UPDATE psina.oidc_keys SET published_at=clock_timestamp()-interval '6 seconds' WHERE state='staged'");
  key('activate',next);
  await rp.verifyId(result.idToken,attempt.nonce);
  const secondAttempt=await rp.start();
  const active=await rp.finish(secondAttempt,await callback(secondAttempt));
  assert(JSON.parse(Buffer.from(active.idToken.split('.')[0],'base64url')).kid===next);
  assert(active.claims.sub===result.claims.sub && active.claims.sid!==result.claims.sid);
  await sql("UPDATE psina.oidc_keys SET verify_until=clock_timestamp()-interval '1 second' WHERE state='retiring'");
  await assert.rejects(rp.verifyId(result.idToken,attempt.nonce));
  assert.equal((await info(result.accessToken)).status,200);
  assert.throws(()=>key('revoke',next));
  const replacement=key('stage').kid;
  key('revoke',next);
  assert.deepEqual(await keys(),[replacement]);
  await assert.rejects(rp.verifyId(active.idToken,secondAttempt.nonce));
  assert.equal((await info(active.accessToken)).status,401);
  assert.equal((await exchangeCode(interrupted,interruptedCode)).status,400);
  assert.equal((await user.post('sessions')).status,403);
  const output=logs()+readFileSync(join(db.root,'postgres.log'),'utf8');
  for(const value of [password,code,attempt.verifier,first.client_secret,result.accessToken,result.idToken]){
    assert(!output.includes(value),'sensitive value in logs');
  }
  console.log(JSON.stringify({publishedBeforeUse:true,overlap:true,retiredRejected:true,
    emergencyRevoked:true,affectedSessionClosed:true,noSecretLogs:true}));
},{oidc:true});
