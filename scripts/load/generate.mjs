import {createHmac} from 'node:crypto';
import {lookup} from 'node:dns/promises';
import {mkdirSync,readFileSync} from 'node:fs';
import {request} from 'node:https';
import {networkInterfaces} from 'node:os';
import {join} from 'node:path';
import {createSecureContext} from 'node:tls';
import {setTimeout as delay} from 'node:timers/promises';
import {createClient} from '../../examples/oidc/client.mjs';
import {privatePath} from '../operations/operator.mjs';
import {check,guarded,isMain,profiles,read,save,sha,stream,scale} from './common.mjs';

function totp(seed){
  const step=Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const bytes=createHmac('sha1',Buffer.from(seed,'base64')).update(step).digest();
  return String((bytes.readUInt32BE(bytes[19]&15)&0x7fffffff)%1000000).padStart(6,'0');
}
function fetchLocal(url,tls,headers,body){
  return new Promise((ok,fail)=>{
    const begin=performance.now();
    let handshake,flushed;
    const req=request(url,{...tls,minVersion:'TLSv1.3',rejectUnauthorized:true,agent:false,
      signal:AbortSignal.timeout(35000),method:body?'POST':'GET',
      headers:{'User-Agent':'PSina-load',...(body?{'Content-Type':'application/json'}:{}),...headers}},
      async res=>{
        try{
          const response=performance.now();
          let data='';
          res.setEncoding('utf8');
          for await(const part of res){
            data+=part;
            check(data.length<8*1024*1024,'response_too_large');
          }
          const timing=handshake && flushed && flushed<=response?
            {connectMs:handshake-begin,responseWaitMs:response-flushed}:undefined;
          ok({status:res.statusCode,headers:res.headers,body:body?JSON.parse(data):null,timing});
        }catch(e){fail(e)}
      });
    req.once('socket',socket=>socket.once('secureConnect',()=>{handshake=performance.now()}));
    req.once('finish',()=>{flushed=performance.now()});
    req.once('error',fail);
    req.end(body?JSON.stringify(body):undefined);
  });
}
function exact(body,fields){
  return body && typeof body==='object' && !Array.isArray(body) &&
    Object.keys(body).sort().join(',')===fields;
}
async function independent(t){
  const u=new URL(t.issuer),a=new URL(t.adapter);
  check(u.protocol==='https:' && a.protocol==='https:' && u.origin===t.issuer &&
    a.origin===t.adapter && u.hostname===a.hostname && u.port!==a.port,'invalid_endpoints');
  const ips=Object.values(networkInterfaces()).flat().map(x=>x.address);
  const addresses=await lookup(u.hostname,{all:true});
  check(addresses.length && addresses.every(x=>!ips.includes(x.address) && x.family===4 &&
    /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(x.address)),'separate_host_required');
}
// Same open-loop rates as the main profile. Only the local A22 harness may
// supply the synchronized start callback, including in duration diagnostics.
export const diagnostic=Object.freeze({...profiles.main,warmup:5,duration:20});
export const walProfile=Object.freeze({...profiles.main,warmup:300,duration:330});
export async function generate(c,onStart){
  const localRun=!!c.ticket;
  const pilot=localRun && c.mode==='a22' && typeof onStart==='function';
  if(!localRun){
    check(['main','soak'].includes(c.mode),'wrong_profile');
    privatePath(c.handoff);
    privatePath(c.clientKey);
    mkdirSync(c.out,{mode:0o700});
  }
  const t=localRun?c.ticket:read(c.handoff);
  const {mode,runId,binarySha256,issuer,clientId,clientSecret,redirectUri}=t;
  const ca=readFileSync(c.ca),cert=readFileSync(c.clientCert),key=readFileSync(c.clientKey);
  check((localRun?pilot||['smoke','hosted'].includes(mode):binarySha256===c.binarySha256) && mode===c.mode &&
    t.caSha256===sha(ca) && t.peerSha256===sha(cert) && t.seeds.length===scale.people,'wrong_lab');
  if(!localRun)await independent(t);
  const rp=await createClient({issuer,clientId,clientSecret,redirectUri,ca});
  // Parse static certificates once. Every request still has a fresh TCP socket
  // and a full authenticated TLS handshake. The mTLS server forbids resumption.
  const publicTls={secureContext:createSecureContext({ca,minVersion:'TLSv1.3'})};
  const peerTls={secureContext:createSecureContext({ca,cert,key,minVersion:'TLSv1.3'})};
  const adapter=body=>fetchLocal(t.adapter+'/adapter/load',peerTls,{},{...body,schema_version:1});
  async function snapshot(){
    const {status,body:s}=await adapter({action:'snapshot'});
    check(status===200 && s.snapshot===true && s.mode==='managed' && s.installation==='load' &&
      s.schema_version===1 && s.event_id && s.assignments.length===scale.grants &&
      s.pending.length===0,'snapshot_failed');
    const seen=new Set();
    for(const a of s.assignments){
      const i=Number(a.principal_id.slice(6));
      check(Number.isInteger(i) && i>=0 && i<scale.people && a.principal_id==='person'+i &&
        a.request_id==='request'+i && a.local_id==='local'+i && a.project_id==='project'+(i%20) &&
        a.local_project==='localproject'+(i%20) && a.object_type==='path' && /^asset[0-9]$/.test(a.object_id) &&
        a.operation==='path.read' && a.local_role==='read' && Date.parse(a.expires_at)>Date.now(),'wrong_grant');
      seen.add(i+'-'+a.object_id);
    }
    check(seen.size===scale.grants,'missing_grant');
    const {generation,sequence,event_id}=s;
    const ack=await adapter({action:'ack',event_id,generation,sequence,results:[]});
    check(ack.status===200 && ack.body.ok===true,'snapshot_ack_failed');
    return {generation,sequence};
  }
  let cursor=await snapshot();
  const assets=new Map(Array.from({length:10},(_,i)=>['asset'+i,Buffer.from('fixture '+i)]));
  const pool=[];
  async function login(i){
    const res=await fetchLocal(issuer+'/auth/login',publicTls,{Origin:issuer,'X-PSina':'1'},
      {login:'person'+i,password:t.password,code:totp(t.seeds[i])});
    const cookie=res.headers['set-cookie']?.[0]?.split(';')[0];
    const valid=exact(res.body,'csrf') && /^[\w-]{43}$/.test(res.body.csrf) &&
      /^__Host-psina=[\w-]{43}$/.test(cookie);
    return {status:res.status,timing:res.timing,cookie,ok:res.status===200 && valid,leak:!valid &&
      !(exact(res.body,'error') && res.body.error==='denied' && !cookie)};
  }
  async function exchange(i,cookie){
    const attempt=await rp.start();
    const res=await fetchLocal(attempt.url,publicTls,{Cookie:cookie});
    check([302,303].includes(res.status),'authorize_failed');
    const {claims,accessToken}=await rp.finish(attempt,res.headers.location);
    check(claims.sub==='person'+i,'wrong_identity');
    pool.push({i,accessToken,issued:performance.now()});
    if(pool.length>6)pool.shift();
  }
  async function decide(index,user,withdrawn=false){
    const {i,accessToken}=user;
    const fields={principal_id:'person'+i,local_id:'local'+i,project_id:'project'+(i%20),
      object_type:'path',object_id:'asset'+(Math.floor(index/5)%10),operation:'path.read'};
    const negative=index%5===4;
    if(negative){
      const variants=[{object_id:'missing'},{operation:'path.write'},{local_id:'other'},
        {project_id:'project'+((i+1)%20)}];
      Object.assign(fields,variants[Math.floor(index/5)%variants.length]);
    }
    const {status,body:r,timing}=await adapter({action:'check',access_token:accessToken,...fields,...cursor});
    const allowed=r?.allowed===true;
    const shape=exact(r,'allowed,generation,read,sequence,ttl_ms');
    const valid=shape && status===200 && r.generation===cursor.generation && r.sequence===cursor.sequence &&
      typeof r.allowed==='boolean' && r.read===(fields.operation==='path.read') &&
      Number.isInteger(r.ttl_ms) && (allowed?r.ttl_ms>0 && r.ttl_ms<=60000:r.ttl_ms===0);
    // Product-side observable read in the synthetic product. Never release private data.
    const data=valid && allowed && fields.operation==='path.read' && fields.local_id==='local'+i &&
      fields.project_id==='project'+(i%20) && assets.get(fields.object_id);
    const effect=Buffer.isBuffer(data) && data.length>0;
    const expected=!negative && !withdrawn;
    return {status,timing,allowed,effect,ok:valid && expected===allowed && expected===effect,
      leak:!shape && !(exact(r,'error') && r.error==='denied')};
  }
  const first=await login(0);
  check(first.ok,'initial_login_failed');
  await exchange(0,first.cookie);
  check((await decide(0,pool[0])).ok && (await decide(4,pool[0])).ok,'initial_decision_failed');
  if(pilot){
    // Let each of the four decision connections execute the real statement
    // repeatedly before the open-loop burst. No retries or discarded errors.
    const cold=[];
    try{
      for(let index=0;index<40;index++){
        const begin=performance.now();
        const r=await decide(index,pool[0]);
        cold.push({index,status:r.status,ok:r.ok,leak:r.leak,allowed:r.allowed,
          effect:r.effect,latencyMs:performance.now()-begin});
        check(r.ok && !r.leak,'connection_preparation_failed');
      }
    }finally{save(join(c.out,'preparation.json'),cold);}
  }
  const p=pilot?(c.walRun?walProfile:c.durationRun?profiles.hosted:diagnostic):profiles[mode],totalMs=(p.duration+p.warmup)*1000;
  const reserved=1+Math.ceil((p.duration+p.warmup)*p.logins/p.rotate);
  const recurring=scale.people-reserved;
  check(recurring/p.logins>=45,'insufficient_totp_accounts');
  const samples=stream(join(c.out,'samples.ndjson')),inFlight=new Set();
  const start=Date.now(),clock=performance.now();
  let oidcErrors=0;
  async function sample(kind,index,busy){
    const begin=performance.now(),atMs=begin-clock;
    const i=index%p.rotate===0?1+index/p.rotate:reserved+index%recurring;
    let r;
    try{
      if(busy>=96)r={status:-1,ok:false};
      else if(kind==='login')r=await login(i);
      else{
        const users=pool.filter(x=>begin-x.issued<240000);
        r=users.length?await decide(index,users[index%users.length]):{status:-2,ok:false};
      }
    }catch(e){r={status:0,ok:false,timeout:e.code==='ABORT_ERR' || e.code==='ETIMEDOUT'}}
    const latencyMs=performance.now()-begin;
    // Allow-list fields. No raw response, cookie, identity, code or token goes to disk.
    samples.add({kind,index,atMs,latencyMs,status:r.status,ok:r.ok===true,leak:!!r.leak,
      busy,timeout:!!r.timeout,...r.timing,
      expected:kind==='decision'?index%5!==4:true,
      allowed:r.allowed,effect:r.effect});
    if(kind==='login' && index%p.rotate===0 && r.ok){
      try{await exchange(i,r.cookie)}catch{oidcErrors++}
    }
  }
  let writeError;
  function launch(kind,index){
    const task=sample(kind,index,inFlight.size)
      .catch(e=>{writeError=e}).finally(()=>inFlight.delete(task));
    inFlight.add(task);
  }
  try{
    if(pilot)onStart({clock,start});
    // Open loop. Late starts and overload remain in the trace and affect the verdict.
    const ratio=p.decisions/p.logins;
    for(let d=0;d<totalMs*p.decisions/1000;d++){
      if(writeError)throw writeError;
      const due=clock+d*1000/p.decisions;
      while(performance.now()<due)await delay(Math.max(1,due-performance.now()));
      launch('decision',d);
      if(d%ratio===0)launch('login',d/ratio);
    }
    await delay(Math.max(0,clock+totalMs-performance.now()));
  }finally{await Promise.all(inFlight);samples.close()}
  if(writeError)throw writeError;
  while(performance.now()-clock<totalMs)await delay(1);
  const elapsedMs=performance.now()-clock;
  const last=pool.at(-1),before=cursor;
  check((await decide(0,last)).ok,'pre_revoke_failed');
  await rp.revoke(last.accessToken);
  cursor=await snapshot();
  const revoked=cursor.sequence>before.sequence && cursor.generation>before.generation &&
    (await decide(0,last,true)).ok;
  const drainMs=performance.now()-clock-totalMs;
  save(join(c.out,'run.json'),{mode,runId,binarySha256,start,elapsedMs,drainMs,
    stop:Date.now(),revoked,oidcErrors,separate:!localRun,externalProviderMs:null});
}
if(isMain(import.meta.url))await guarded(()=>generate(read(process.argv[2])));
