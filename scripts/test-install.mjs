// Destructive service lifecycle test for disposable GitHub runners ONLY.
// Use only the staged medium and Node built-ins once connectivity is blocked.
import {spawnSync} from 'node:child_process';
import {createHmac,randomBytes} from 'node:crypto';
import {existsSync,readFileSync,writeFileSync,realpathSync,chmodSync,mkdirSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {request} from 'node:https';
import {createServer} from 'node:net';

const [lab,consent]=process.argv.slice(2);
if(consent!=='--disposable-github-vm' || !lab || !existsSync(join(lab,'runner-only')))throw Error('wrong environment');
const medium=realpathSync.native(resolve(lab));
const toolkit=join(medium,'trusted','install');
const {root,windows,sha}=await import(pathToFileURL(join(toolkit,'plan.mjs')));
const {platform}=await import(pathToFileURL(join(toolkit,windows?'windows.mjs':'linux.mjs')));
const file=join(medium,'node.json'),bundle=join(medium,'delivery'),tls=join(medium,'tls');
const c={version:'0.9.0',root,bundle,tls,host:'127.0.0.1',serverName:'127.0.0.1',port:18443,dbPort:15432};
const save=()=>writeFileSync(file,JSON.stringify(c),{mode:0o600});
const check=(condition,code)=>{if(!condition)throw Error(code)};
const info=data=>console.log(JSON.stringify({A09:process.platform,...data}));
const run=(exe,args)=>spawnSync(exe,args,{cwd:medium,encoding:'utf8',timeout:420000,windowsHide:true});
const step=(action,goal,approval,pause,expected)=>{
  const start=Date.now();
  const result=run(process.execPath,[join(toolkit,'main.mjs'),action,file,goal,approval,pause].filter(Boolean));
  info({action,goal,expected:expected??'success',exit:result.status,elapsedMs:Date.now()-start});
  check(!result.error,'installer_subprocess_failed');
  if(result.status!==0) {
    const err=JSON.parse(result.stderr.trim().split('\n').at(-1));
    check(expected && err.reason===expected,'installer_'+action+'_'+err.confirmed+'_'+err.reason);
    return;
  }
  check(!expected,'unexpected_success_'+expected);
  return JSON.parse(result.stdout);
};
const plan=(goal='install')=>step('plan',goal);
const apply=(goal,approval)=>step('apply',goal,approval);
const status=()=>step('status');
const proof=()=>platform('proof',{...c,keyPath:join(tls,'key.pem'),owned:true,phase:'ready'});
const hash=path=>sha(readFileSync(path));
const ledger=()=>hash(join(root,'state.json'));
const cluster=()=>readFileSync(join(root,'db','data','global','pg_control')).subarray(0,8).toString('hex');
const ca=readFileSync(join(tls,'ca.pem'));
const origin='https://'+c.host+':'+c.port;
function send(path,data,session) {
  return new Promise((ok,fail)=>{
    const req=request(origin+path,{method:data?'POST':'GET',agent:false,ca,
      headers:{'X-PSina':'1',Origin:origin,'Content-Type':'application/json',
        ...(session?{Cookie:session.cookie,'X-CSRF':session.csrf}:{})},signal:AbortSignal.timeout(20000)},res=>{
      let text='';
      res.on('data',s=>text+=s);
      res.on('error',fail);
      res.on('end',()=>ok({status:res.statusCode,text,headers:res.headers}));
    });
    req.on('error',fail);
    req.end(data&&JSON.stringify(data));
  });
}
async function post(name,data) {
  const r=await send('/auth/'+name,data);
  check(r.status===200,'auth_'+name);
  return JSON.parse(r.text);
}
function otp(seed){
  let bits='';
  for(const s of seed.replaceAll('=',''))bits+='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(s).toString(2).padStart(5,'0');
  const bytes=Buffer.from(bits.match(/.{8}/g).map(s=>parseInt(s,2)));
  const time=Buffer.alloc(8);
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const mac=createHmac('sha1',bytes).update(time).digest();
  return String((mac.readUInt32BE(mac[19]&15)&0x7fffffff)%1000000).padStart(6,'0');
}
async function human(){
  const studio='tide',login='operator';
  const cli=join(root,'payload','bin',windows?'psina.exe':'psina');
  const args=['bootstrap',join(root,'admin','db.json'),studio,login];
  const result=run(cli,args);
  check(result.status===0,'human_bootstrap');
  const ticket={studio,login,token:JSON.parse(result.stdout).token};
  const {seed,challenge}=await post('setup',ticket);
  const password=randomBytes(32).toString('base64url');
  const {codes}=await post('activate',{...ticket,challenge,password,code:otp(seed)});
  check(codes.length===10 && run(cli,args).status!==0,'bootstrap_closed');
  return async()=>{
    const response=await send('/auth/login',{login,password,code:codes.shift()});
    check(response.status===200,'real_sign_in');
    const cookie=response.headers['set-cookie'].find(x=>x.startsWith('__Host-psina=')).split(';')[0];
    const csrf=JSON.parse(response.text).csrf;
    const who=await send('/api/v1/whoami',null,{cookie,csrf});
    check(who.status===200,'authenticated_identity');
    const {data}=JSON.parse(who.text);
    check(data.owner && data.login===login,'wrong_owner');
    return data.id;
  };
}
async function test(){
  check(!existsSync(root),'nonempty_runner');
  mkdirSync(join(medium,'evidence'));
  const manifest=join(bundle,'manifest.json'),sig=join(bundle,'manifest.sig');
  const bad=join(bundle,'web','index.html');
  save();
  const original=readFileSync(bad);
  const altered=Buffer.from(original);altered[2]^=1;
  writeFileSync(bad,altered);
  step('plan','install',null,null,'hash_mismatch');
  writeFileSync(bad,original);
  const signature=readFileSync(sig);
  writeFileSync(sig,Buffer.alloc(64));
  step('plan','install',null,null,'invalid_signature');
  writeFileSync(sig,signature);
  const key=join(tls,'key.pem');
  if(!windows){
    chmodSync(key,0o644);
    step('plan','install',null,null,'secret_permissions');
    chmodSync(key,0o600);
  }
  c.serverName='wrong.example';save();
  step('plan','install',null,null,'certificate_untrusted');
  c.serverName=c.host;save();
  const foreign=createServer();
  await new Promise((ok,fail)=>foreign.once('error',fail).listen(c.dbPort,c.host,ok));
  try{
    step('plan','install',null,null,'port_unavailable');
    check(foreign.listening,'unrelated_port_modified');
  }finally{await new Promise(resolve=>foreign.close(resolve))}
  const first=plan();
  check(first.manifestSha256===hash(manifest) && first.planId===plan().planId,'plan_not_stable');
  c.port++;save();
  step('apply','install',first.planId,null,'stale_plan');
  c.port--;save();
  check(!existsSync(root),'plan_wrote_to_target');
  info({preflight:'pass',signature:'rejected',tamper:'rejected',stale:'rejected',planWrites:0,manifest:first.manifestSha256});
  const stopped=step('apply','install',first.planId,'--through-cluster');
  check(stopped.paused && stopped.phase==='cluster','checkpoint');
  const before=cluster();
  const resumed=plan();
  check(resumed.phase==='cluster' && !resumed.steps.includes('init'),'second_cluster');
  step('apply','install',first.planId,null,'stale_plan');
  info({interrupted:'cluster',resume:resumed.steps});
  const installed=apply('install',resumed.planId);
  check(installed.live && installed.ready && installed.services.automatic && before===cluster(),'install_failed');
  const identities=proof();
  check(identities.isolated && identities.automatic,'privileges');
  const initial=status();
  const signIn=await human();
  const owner=await signIn();
  const snapshot=()=>[cluster(),hash(join(root,'app','factors')),hash(join(root,'app','signing',initial.kid+'.pk8')),
    hash(join(root,'admin','migrator')),hash(join(root,'app','runtime')),hash(join(root,'app','key.pem'))].join('/');
  const saved=snapshot(),journal=ledger();
  const repeat=plan();
  check(!repeat.steps.length && !apply('install',repeat.planId).changed && journal===ledger() &&
    snapshot()===saved && owner===await signIn(),'repeat_changed_data');
  info({live:true,ready:true,ownerLogin:true,isolated:identities.isolated,automatic:identities.automatic,repeat:'no_changes'});
  const restart=apply('restart',plan('restart').planId);
  const after=proof();
  check(restart.ready && identities.appPid!==after.appPid && identities.dbPid!==after.dbPid &&
    snapshot()===saved && owner===await signIn(),'restart_failed');
  const record=status();
  check(record.kid===initial.kid,'changed_signing_key');
  const removed=apply('remove',plan('remove').planId);
  check(!removed.live && !removed.ready && removed.services.app==='absent' &&
    removed.services.db==='absent' && snapshot()===saved,'removal_failed');
  const final=status();
  const evidence={manifest:first.manifestSha256,os:process.platform,version:first.version,automatic:true,
    bootTested:false,independentIdentities:[identities.appUser,identities.dbUser],
    owner,signIns:3,unchanged:true,appAndDatabaseRestarted:true,retained:true,history:final.history,
    access:{isolated:identities.isolated,app:identities.appUser,db:identities.dbUser,adminSecrets:'administrators_only'},
    preflight:{writes:0,corruptSignature:'rejected',tamper:'rejected',stalePlan:'rejected',portConflict:'rejected'},
    initialPlan:first.steps,resumedPlan:resumed.steps,repeatedPlan:repeat.steps,live:true,ready:true};
  for(const [name,value] of [['manifest.json',readFileSync(manifest)],['report.json',JSON.stringify(evidence)]]){
    writeFileSync(join(medium,'evidence',name),value,{flag:'wx'});
  }
  info(evidence);
}
try{await test()}catch(e){
  const code=/^[a-z0-9_]+$/.test(e.message)?e.message:e.code||'test_failed';
  info({failure:code,at:e.stack?.match(/test-install.mjs:(\d+)/)?.[1]});
  process.exitCode=1;
}
