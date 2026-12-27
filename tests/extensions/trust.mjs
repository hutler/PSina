// Private fixture for one operator-approved origin. Secrets and JWTs never
// cross the test log boundary, including failed console invocations.
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {createHash,createHmac,randomBytes,randomUUID,timingSafeEqual,X509Certificate} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:https';
import {join,resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {pathToFileURL} from 'node:url';
import {promisify} from 'node:util';
import {createClient} from '../../examples/oidc/client.mjs';
import {withAccounts} from '../../scripts/account-lab.mjs';
import {enroll} from '../../scripts/external-setup.mjs';
import {peer} from '../../scripts/mtls.mjs';
import {publisher} from './signature.mjs';

const execute=promisify(execFile);
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const hex=x=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x);
const probe='/.well-known/psina/probe';
function save(lab,data){
  const file=join(lab.db.root,randomUUID());
  writeFileSync(file,data,{mode:0o600,flag:'wx'});
  return file;
}

async function prepareFile(lab,value){
  const file=save(lab,JSON.stringify(value));
  let result;
  try {
    result=await execute(lab.service,['extension-prepare',lab.migration,file],{
      windowsHide:true,timeout:15000,maxBuffer:16384,
      env:{...process.env,HTTPS_PROXY:'http://127.0.0.1:1',NO_PROXY:''}
    });
  } catch(e) {
    const code=/^psina: ([a-z0-9_]+)\s*$/.exec(e.stderr??'')?.[1];
    if(e.code!==1 || e.stdout || !code) throw Error('Unexpected console failure');
    throw Object.assign(Error('Console rejected configuration'),{code});
  }
  assert.ok(!result.stderr);
  let pair;
  try {pair=JSON.parse(result.stdout);} catch {throw Error('Invalid console response');}
  assert.ok(Object.keys(pair).length===2 &&
    [pair.client_id,pair.client_secret].every(x=>typeof x==='string' && /^[a-zA-Z0-9_-]{43}$/.test(x)));
  return pair;
}

export async function withProbe(lab,params,fn){
  const {ip='127.0.0.1',host=ip,installation,studio='tide',product='studio.wiki',
    revision=1,adapter_fingerprint=null}=params;
  const tls=prefix=>Object.fromEntries(['cert','key'].map(k=>
    [k,readFileSync(join(lab.db.root,'tls',prefix+k+'.pem'))]));
  const key=randomBytes(32);
  const tls_fingerprint=digest(new X509Certificate(tls('').cert).raw);
  const state={probes:[],logouts:[],unexpected:0,fault:null,beforeReply:null};
  let config;
  function mac(side,nonce){
    const {origin,redirect_uri,logout_uri}=config;
    return createHmac('sha256',key).update(JSON.stringify(['psina-probe-v1',side,installation,
      studio,product,revision,origin,redirect_uri,logout_uri,adapter_fingerprint,nonce])).digest('hex');
  }
  async function handle(req,res){
    if(params.browser && req.method==='GET' && 'https://'+req.headers.host===config.origin){
      return params.browser(req,res,config.origin);
    }
    const finish=(status,value,location)=>res.writeHead(status,{
      'content-type':'application/json','cache-control':'no-store',
      ...(location?{location}:{})
    }).end(value?JSON.stringify(value):'');
    if(req.method!=='POST' || ![probe,'/backchannel'].includes(req.url) ||
      'https://'+req.headers.host!==config.origin){
      state.unexpected++;
      return finish(404);
    }
    let raw='';
    req.setEncoding('utf8');
    for await(const part of req){
      raw+=part;
      if(raw.length>8192) return finish(413);
    }
    const redirect=()=>finish(307,null,config.origin+'/unapproved');
    if(req.url==='/backchannel'){
      const token=new URLSearchParams(raw).get('logout_token');
      if(!token) return finish(400);
      state.logouts.push(token);
      return state.fault==='redirect'?redirect():finish(204);
    }
    if(req.headers['content-type']!=='application/json')return finish(400);
    const body=JSON.parse(raw);
    if(Object.keys(body).length!==3 || !hex(body.nonce) || !hex(body.mac))return finish(400);
    const ok=body.installation===installation &&
      timingSafeEqual(Buffer.from(body.mac),Buffer.from(mac('request',body.nonce)));
    state.probes.push({ok,nonce:body.nonce});
    if(state.fault==='accept-invalid')return finish(200);
    if(!ok)return finish(403);
    if(state.beforeReply)await state.beforeReply();
    if(state.fault==='redirect')return redirect();
    const reply={nonce:body.nonce,mac:mac('response',body.nonce)};
    if(state.fault==='replay')reply.nonce=state.probes.at(-2).nonce;
    if(state.fault==='reflect')reply.mac=body.mac;
    if(state.fault==='extra')reply.unexpected=true;
    if(state.fault==='oversize')reply.mac='a'.repeat(2048);
    return finish(200,reply);
  }
  const server=createServer({...tls(''),minVersion:'TLSv1.3'},(req,res)=>{
    handle(req,res).catch(()=>{state.unexpected++;res.destroy();});
  });
  server.listen(0,ip);
  await once(server,'listening');
  try{
    const origin='https://'+host+':'+server.address().port;
    config=Object.freeze({installation,studio,product,revision,origin,ip,ca_file:lab.caFile,
      tls_fingerprint,probe_secret_file:save(lab,key),adapter_fingerprint,
      redirect_uri:origin+'/callback',logout_uri:origin+'/backchannel'});
    const prepare=(change={})=>prepareFile(lab,{...config,...change});
    const certificate=next=>server.setSecureContext({...tls(next?'next-':''),minVersion:'TLSv1.3'});
    return await fn({config,prepare,origin,state,certificate});
  } finally {
    const done=once(server,'close');
    server.close();
    server.closeAllConnections();
    await done;
    key.fill(0);
  }
}

async function registerTypes(lab){
  const author=publisher(lab);
  author.pin();
  for(const name of ['wiki','login']){
    const bytes=readFileSync('schemas/extensions/'+name+'.json');
    const hash=author.stage(author.envelope(bytes));
    assert.equal(hash,digest(bytes));
    // Isolate transport verification from administrative approvals in T175.
    const {migrator}=lab.db;
    await migrator.query(`INSERT INTO psina.service_types(product,publisher_id)
      SELECT product,publisher_id FROM psina.extension_staged WHERE digest=$1`,[hash]);
    await migrator.query(`INSERT INTO psina.service_revisions(product,revision,publisher_id,digest,manifest)
      SELECT product,revision,publisher_id,digest,convert_from(signed_bytes,'utf8')::jsonb
      FROM psina.extension_staged WHERE digest=$1`,[hash]);
  }
}

async function logout(lab,owner,fixture,pair){
  const {state,config,certificate}=fixture;
  const {migrator}=lab.db;
  const issue=id=>migrator.query(`INSERT INTO psina.oidc_grants
    (client_id,session_id,principal_id,kid,access_hash)
    SELECT $1,id,principal_id,'trust-test',$2 FROM psina.sessions WHERE principal_id=$3 LIMIT 1
    RETURNING sid`,[id,randomBytes(32),owner.id]);
  // The staged registration cannot issue grants. Since migration 040 the
  // database also rejects issuance if a client is enabled out of band.
  const {rows:[{version}]}=await migrator.query('SELECT max(version) AS version FROM psina.schema_migrations');
  await assert.rejects(issue(pair.client_id),{code:version>=40?'42501':'23514'});
  if(version>=40){
    await migrator.query('BEGIN');
    try {
      await migrator.query('UPDATE psina.oidc_clients SET enabled=true WHERE client_id=$1',[pair.client_id]);
      await assert.rejects(issue(pair.client_id),{code:'42501',message:'extension login denied'});
    } finally {await migrator.query('ROLLBACK');}
  }
  // Model an existing RP with an outstanding session at cutover. Bind it
  // to the verified endpoint before revocation. No trigger is bypassed.
  const clientId=randomBytes(32).toString('base64url'),clientSecret=randomBytes(32).toString('base64url');
  const rp=await createClient({issuer:lab.base,clientId,clientSecret,ca:lab.ca,redirectUri:config.redirect_uri});
  await migrator.query(`INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri,secret_hash,logout_uri)
    VALUES ($1,'web',$2,$3,$4)`,[clientId,config.redirect_uri,Buffer.from(digest(clientSecret),'hex'),config.logout_uri]);
  const {rows:[{sid}]}=await issue(clientId);
  const cutover=await migrator.query(`INSERT INTO psina.extension_trust
    (installation_id,studio_id,product,revision,origin,client_id,fingerprint,evidence,ip,tls_fingerprint,ca_pem)
    SELECT 'wiki-cutover',studio_id,product,revision,origin,$1,$2,evidence,ip,tls_fingerprint,ca_pem
    FROM psina.extension_trust WHERE client_id=$3`,[clientId,peer(lab,'c').fingerprint,pair.client_id]);
  assert.equal(cutover.rowCount,1);
  const poll=async condition=>{
    for(let i=0;i<120;i++){
      const {rows:[record]}=await migrator.query(
        'SELECT attempts,ack_at,jti FROM psina.logout_queue WHERE sid=$1',[sid]);
      if(condition(record))return record;
      await delay(100);
    }
    throw Error('Timed out waiting for back-channel delivery');
  };
  // A second certificate for the exact same host and CA must see no HTTP.
  certificate(true);
  await migrator.query('UPDATE psina.oidc_clients SET enabled=false WHERE client_id=$1',[clientId]);
  const first=await poll(r=>r.attempts>=1);
  // The attempt is leased before TLS starts. Wait until a second lease to
  // prove the first attempt returned without delivering the JWT.
  const second=await poll(r=>r.attempts>=2 || r.ack_at);
  assert.ok(!first.ack_at && !second.ack_at && !state.logouts.length);
  await delay(500);
  certificate(false);
  state.fault='redirect';
  const retry=()=>migrator.query('UPDATE psina.logout_queue SET next_at=now() WHERE sid=$1',[sid]);
  await retry();
  const rejected=await poll(r=>state.logouts.length>0 || r.ack_at);
  await delay(400);
  assert.ok(!rejected.ack_at && state.unexpected===0 && state.logouts.length===1);
  state.fault=null;
  await retry();
  const ack=await poll(r=>r.ack_at);
  assert.ok(ack.jti===first.jti && state.logouts.length===2 && state.unexpected===0);
  for(const [index,token] of state.logouts.entries()){
    const claims=await rp.verifyLogout(token);
    assert.ok(claims.sub===owner.id && claims.sid===sid && claims.jti===ack.jti &&
      claims.duplicate===(index===1));
  }
}

export async function testTrust(){
  await withAccounts(async lab=>{
    const owner=await enroll(lab,null,'owner');
    await registerTypes(lab);
    const {migrator,app}=lab.db;
    const count=async()=>Number((await migrator.query('SELECT count(*) n FROM psina.oidc_clients')).rows[0].n);
    const adapter_fingerprint=peer(lab,'a').fingerprint;
    const bad={code:'invalid_extension_trust'},failed={code:'extension_probe_failed'};
    await assert.rejects(app.query('SELECT * FROM psina.extension_trust'),{code:'42501'});
    const site={installation:'wiki-a',adapter_fingerprint,host:'localhost',ip:'127.0.0.2'};
    await withProbe(lab,site,async fixture=>{
      const {config,origin,state,prepare,certificate}=fixture;
      const changed=target=>({origin:target,redirect_uri:target+'/callback',logout_uri:target+'/backchannel'});
      const before=await count();
      for(const change of [{product:'studio.unknown'},{studio:'north'},{revision:2},{extra:true},
        {ca_file:save(lab,Buffer.concat([lab.ca,Buffer.from('\nextradata\n')]))},
        {ca_file:join(lab.db.root,'tls','key.pem')},{probe_secret_file:save(lab,randomBytes(31))},
        {adapter_fingerprint:null},{adapter_fingerprint:config.tls_fingerprint},
        {ip:'169.254.169.254'},{ip:'0.0.0.0'},{ip:'100.100.100.200'},{ip:'::1'},
        changed('https://127.0.0.1:1'),changed('http://localhost'),changed('https://*.test'),
        {redirect_uri:origin+'/cb?x=1'},{redirect_uri:origin+'//cb'},{redirect_uri:origin+probe},
        {logout_uri:config.redirect_uri},{logout_uri:origin+'/../out'},{logout_uri:'https://other.invalid/out'}]){
        await assert.rejects(prepare(change),bad);
      }
      assert.equal(state.probes.length,0);
      await assert.rejects(prepare(changed('https://wiki.example.test:'+new URL(origin).port)),failed);
      await assert.rejects(prepare({ca_file:join(lab.db.root,'tls','adapter-ca.pem')}),failed);
      await assert.rejects(prepare({tls_fingerprint:'0'.repeat(64)}),failed);
      certificate(true);
      await assert.rejects(prepare(),failed);
      certificate(false);
      assert.equal(state.probes.length,0);
      for(const change of [{redirect_uri:origin+'/other'},{adapter_fingerprint:peer(lab,'b').fingerprint},
        {probe_secret_file:save(lab,randomBytes(32))}]){
        await assert.rejects(prepare(change),failed);
      }
      for(const fault of ['accept-invalid','redirect','reflect','replay','extra','oversize']){
        state.fault=fault;
        await assert.rejects(prepare(),failed);
      }
      state.fault=null;
      const enabled=value=>migrator.query('UPDATE psina.extension_publishers SET enabled=$1',[value]);
      state.beforeReply=()=>enabled(false);
      await assert.rejects(prepare(),bad);
      state.beforeReply=null;
      const calls=state.probes.length;
      await assert.rejects(prepare(),bad);
      assert.equal(state.probes.length,calls);
      await enabled(true);
      assert.equal(await count(),before);
      const pair=await prepare();
      assert.deepEqual(state.probes.slice(-2).map(p=>p.ok),[false,true]);
      assert.equal(new Set(state.probes.map(p=>p.nonce)).size,state.probes.length);
      assert.equal(state.unexpected,0);
      await assert.rejects(prepare(),bad);
      assert.equal(await count(),before+1);
      const {rows:[saved]}=await migrator.query(`SELECT t.*,c.enabled,c.secret_hash FROM psina.extension_trust t
        JOIN psina.oidc_clients c USING(client_id) WHERE t.installation_id='wiki-a'`);
      assert.ok(!saved.enabled && saved.client_id===pair.client_id && saved.fingerprint===adapter_fingerprint &&
        saved.peer_proven===null && saved.ip===site.ip && saved.tls_fingerprint===config.tls_fingerprint &&
        saved.origin===origin && saved.ca_pem.equals(lab.ca) && hex(saved.evidence) &&
        saved.secret_hash.toString('hex')===digest(pair.client_secret));
      await withProbe(lab,{installation:'wiki-b',adapter_fingerprint:peer(lab,'b').fingerprint},async other=>{
        await assert.rejects(other.prepare({adapter_fingerprint}),bad);
        assert.equal(other.state.probes.length,0);
        const second=await other.prepare();
        assert.ok(second.client_id!==pair.client_id && second.client_secret!==pair.client_secret);
      });
      await withProbe(lab,{installation:'chat',product:'studio.chat'},async other=>{
        await assert.rejects(other.prepare({adapter_fingerprint:peer(lab,'b').fingerprint}),bad);
        const chat=await other.prepare();
        assert.ok(chat.client_id!==pair.client_id && chat.client_secret!==pair.client_secret);
      });
      await logout(lab,owner,fixture,pair);
      assert.ok(!lab.logs().includes(pair.client_secret));
      console.log(JSON.stringify({test:'T174-trust',commit:process.env.GITHUB_SHA,os:process.platform,
        probes:state.probes.length,unexpected:state.unexpected,duplicateDenied:true,
        registrationEvidence:saved.evidence,foreignCertDeliveries:0,backchannelVerified:true}));
    });
  },{oidc:true,adapters:true});
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href)await testTrust();
