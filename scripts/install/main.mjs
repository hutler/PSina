// Run from the operator's separately trusted toolkit, never from delivery.
import {randomBytes,randomUUID} from 'node:crypto';
import {chmodSync,closeSync,existsSync,fsyncSync,mkdirSync,openSync,
  readFileSync,renameSync,unlinkSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {binary,check,health,local,payload,phases,plan,root,run,snapshot,stateFile,verify,windows} from './plan.mjs';
import {platform as linux} from './linux.mjs';
import {platform as win} from './windows.mjs';

const platform=windows?win:linux;
const admin=join(root,'admin'),app=join(root,'app'),db=join(root,'db');
const lock=join(dirname(root),'.psina-install.lock');
const save=(file,data)=>writeFileSync(file,data,{flag:'wx',mode:0o600,flush:true});
const directory=path=>mkdirSync(path,{mode:0o700});
function checkpoint(state,step,planId) {
  state.generation++;
  state.history=[...state.history.slice(-63),{step,planId,at:new Date().toISOString()}];
  const tmp=join(root,'.checkpoint-'+randomUUID());
  save(tmp,JSON.stringify(state));
  renameSync(tmp,stateFile);
  if(!windows){
    const fd=openSync(root,'r');
    try{fsyncSync(fd)}finally{closeSync(fd)}
  }
}
function copyPayload(c,proof) {
  if(!existsSync(payload)){
    const stage=join(root,'payload-'+randomUUID());
    directory(stage);
    const files=JSON.parse(readFileSync(join(c.bundle,'manifest.json'))).files.map(x=>x.path);
    for(const name of [...files,'manifest.json','manifest.sig']){
      const dest=join(stage,name);
      mkdirSync(dirname(dest),{recursive:true,mode:0o755});
      // Never import source ownership, ACLs or alternate streams from the carrier.
      writeFileSync(dest,readFileSync(join(c.bundle,name)),{flag:'wx',mode:0o600});
      if(!windows)chmodSync(dest,/^(postgres\/)?bin\//.test(name)?0o755:0o644);
    }
    if(!windows)chmodSync(stage,0o755);
    check(verify(stage,c.version).manifestSha256===proof,'staged_payload_changed');
    renameSync(stage,payload);
  } else {
    check(verify(payload,c.version).manifestSha256===proof,'installed_payload_changed');
  }
}
function prepare(c,proof) {
  copyPayload(c,proof);
  for(const dir of [app,admin,db]){
    if(!existsSync(dir))directory(dir);
    local(dir,true);
  }
  function ensure(file,bytes) {
    if(!existsSync(file))save(file,bytes);
    check(local(file).size===bytes.length && readFileSync(file).equals(Buffer.from(bytes)),'partial_file');
  }
  for(const name of ['cert.pem','key.pem','ca.pem'])ensure(join(app,name),readFileSync(join(c.tls,name)));
  for(const file of [join(admin,'migrator'),join(app,'runtime'),join(db,'initpw')]){
    if(!existsSync(file))save(file,randomBytes(32).toString('hex')+'\n');
    check(local(file).size===65 && /^[0-9a-f]{64}\n$/.test(readFileSync(file,'utf8')),'partial_secret');
  }
  const factors=join(app,'factors');
  if(!existsSync(factors))save(factors,randomBytes(32));
  check(local(factors).size===32,'partial_secret');
  const database=password_file=>({port:c.dbPort,name:'postgres',password_file});
  const config=(file,data)=>ensure(file,Buffer.from(JSON.stringify(data)));
  config(join(admin,'local.json'),database(join(db,'initpw')));
  config(join(admin,'db.json'),database(join(admin,'migrator')));
  const integration={};
  if(c.integration){
    integration.adapter_listen=c.host+':'+c.integration.adapterPort;
    integration.adapter_ca_file=join(app,'adapter-ca.pem');
    integration.external_dir=join(app,'external');
    ensure(integration.adapter_ca_file,readFileSync(c.integration.adapterCA));
    if(!existsSync(integration.external_dir))directory(integration.external_dir);
    local(integration.external_dir,true);
  }
  config(join(app,'server.json'),{...integration,listen:c.host+':'+c.port,server_name:c.serverName,
    certificate_file:join(app,'cert.pem'),private_key_file:join(app,'key.pem'),ca_file:join(app,'ca.pem'),
    factor_key_file:factors,oidc_key_dir:join(app,'signing'),database:database(join(app,'runtime'))});
}
function configure() {
  const cmd=(...args)=>run(binary(payload),args,'configuration_failed');
  const file=join(admin,'db.json');
  cmd('provision-local',root);
  cmd('migrate',file);
  const {kid}=JSON.parse(cmd('oidc-key',file,join(app,'signing'),'init'));
  check(/^[0-9a-f]{64}$/.test(kid),'signing_key_missing');
  return kid;
}
async function status(c) {
  const services=platform('inspect',c);
  const live=services.app==='running' && await health(c,'live');
  const ready=live && await health(c,'ready');
  return {services,live,ready};
}
async function started(c) {
  const until=Date.now()+45000;
  do{
    if(await health(c,'live') && await health(c,'ready'))return;
    await delay(350);
  }while(Date.now()<until);
  throw Error('not_ready');
}
let confirmed='absent';
async function apply(file,goal,approval,pause) {
  check(/^[a-f0-9]{64}$/.test(approval),'approval_required');
  const initial=await plan(file,goal,platform);
  check(initial.report.planId===approval,'stale_plan');
  check(!pause || (pause==='--through-cluster' && initial.report.steps.includes('init')) ||
    (pause==='--through-database' && initial.report.steps.includes('start-db') &&
      initial.report.steps.includes('configure')),'invalid_pause');
  const {c,report,last,binding}=initial;
  confirmed=c.phase;
  if(!report.steps.length) {
    const current=await status(c);
    check(goal==='remove'||current.ready,'not_ready');
    return {changed:false,phase:c.phase,...current};
  }
  // Serialize apply on this node. Re-read state after acquiring the lock.
  save(lock,JSON.stringify({pid:process.pid,planId:approval}));
  try{
    check((await plan(file,goal,platform)).report.planId===approval,'stale_plan');
    const state=last??{binding,integration:!!c.integration,generation:0,history:[]};
    for(const step of report.steps){
      let phase;
      if(step==='claim'){
        directory(root);
        platform('protect',c);
        c.owned=true;
        phase='claimed';
      }else if(step==='files'){
        prepare(c,report.manifestSha256);
        state.snapshot=snapshot(state);
        phase='files';
      }else if(step==='configure'){
        state.kid=configure();
        state.snapshot=snapshot(state);
        phase='configured';
      }else{
        platform(step,c);
        if(step==='init')phase='cluster';
        if(step==='start-db')phase=state.kid?'configured':'database';
        if(step==='remove')phase=state.kid?'removed':'cluster';
        if(step==='start-app'||step==='restart'){
          await started(c);
          phase='ready';
        }
      }
      check(phases.includes(phase),'invalid_checkpoint');
      state.phase=c.phase=phase;
      checkpoint(state,step,approval);
      confirmed=phase;
      process.stderr.write(JSON.stringify({step,confirmed})+'\n');
      if(pause==='--through-'+phase)return {changed:true,phase,paused:true};
    }
    const current=await status(c);
    if(goal==='remove')check(current.services.app==='absent'&&current.services.db==='absent','remove_failed');
    else check(current.services.automatic && current.ready,'not_ready');
    return {changed:true,phase:state.phase,...current};
  }finally{unlinkSync(lock)}
}
async function main() {
  const [op,file,goal,approval,pause,...extra]=process.argv.slice(2);
  check(!extra.length && file && ['plan','apply','status'].includes(op),'usage');
  if(op==='status'){
    check(!goal,'usage');
    const {c,last}=await plan(file,'status',platform);
    return {phase:c.phase,history:last.history,kid:last.kid,...await status(c)};
  }
  check(['install','restart','remove'].includes(goal),'invalid_goal');
  if(op==='plan'){
    check(!approval,'usage');
    return (await plan(file,goal,platform)).report;
  }
  return apply(file,goal,approval,pause);
}
try {console.log(JSON.stringify(await main()))}
catch(e) {
  const reason=e.code==='EEXIST'?'busy_or_conflict':e.code==='EACCES'?'permission_denied':
    /^[a-z0-9_]{3,112}$/.test(e.message)?e.message:'installation_failed';
  console.error(JSON.stringify({reason,confirmed,recovery:'inspect_state_and_replan'}));
  process.exitCode=1;
}
