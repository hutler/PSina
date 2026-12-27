// Disposable unprivileged integration runner. No real service registration.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {cpSync,existsSync,mkdirSync,mkdtempSync,readFileSync,rmSync,unlinkSync,writeFileSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {build,copy,npm,root} from './build.mjs';
import {check,exe,hash,json,platform,sdk} from './verify.mjs';

const {RUNNER_TEMP:temp,GITHUB_SHA:commit,PSINA_PRIOR:prior}=process.env;
let stage='preflight';
const fileHash=file=>hash(readFileSync(file));
const write=(file,value)=>writeFileSync(file,JSON.stringify(value,null,2)+'\n',{flag:'wx'});
function run(node,args,cwd,variables={},timeout=180000){
  const child=spawnSync(node,args,{cwd,encoding:'utf8',timeout,windowsHide:true,
    env:{...process.env,...variables},maxBuffer:4*1024**2});
  if(child.status!==0){
    // No raw output. Child exceptions can include tokens and paths.
    const short=child.stderr?.trim().split('\n').at(-1);
    let known={};
    try{known=JSON.parse(short)}catch{}
    const safe=value=>typeof value==='string' && /^[a-z0-9_]{2,45}$/i.test(value)?value:undefined;
    console.error(JSON.stringify({stage,exit:child.status,failedStep:safe(known.stage),
      reason:safe(known.reason)||safe(known.code)||safe(child.error?.code)}));
    throw Error('child_failed');
  }
  return child.stdout;
}
function negatives(dir,expected){
  const args=[join(dir,'trusted/extensions-verify.mjs'),join(dir,'delivery'),join(dir,'extensions'),commit];
  function reject(code,next=args){
    const child=spawnSync(process.execPath,next,{windowsHide:true,encoding:'utf8',timeout:240000});
    assert.equal(child.status,1);
    assert.deepEqual(JSON.parse(child.stderr),{verified:false,reason:code});
  }
  const flip=(name,code)=>{
    const file=join(dir,name),before=readFileSync(file),after=Buffer.from(before);
    after[Math.floor(before.length/2)]^=1;
    try{writeFileSync(file,after);reject(code);}
    finally{writeFileSync(file,before);}
  };
  flip('extensions/manifest.sig','signature');
  flip('extensions/payload/'+sdk,'content');
  flip('delivery/manifest.json','core_mismatch');
  const extra=join(dir,'extensions/payload/unlisted.txt');
  writeFileSync(extra,'unlisted',{flag:'wx'});
  try{reject('content');}finally{unlinkSync(extra);}
  reject('wrong_release',[...args.slice(0,3),(commit[0]==='0'?'1':'0')+commit.slice(1)]);
  assert.deepEqual(JSON.parse(run(process.execPath,args,dir)),expected);
  return {signature:true,changedArchive:true,changedCore:true,unexpectedFile:true,wrongRevision:true,
    cleanRecheck:true};
}

function offline(node,work,payload){
  const app=join(work,'consumer');
  mkdirSync(app);
  copy(join(payload,sdk),join(app,sdk));
  write(join(app,'package.json'),{name:'clean-consumer',version:'1.0.0',private:true});
  const cache=join(work,'empty-cache');
  check(!existsSync(cache));
  run(process.execPath,[npm,'install','--offline','--ignore-scripts','--no-bin-links','--no-audit',
    '--no-fund','--no-save','--cache',cache,'./'+sdk],app);
  const pkg=join(app,'node_modules/@psina/extensions');
  const metadata=json(join(pkg,'package.json'));
  check(metadata.name==='@psina/extensions' && metadata.version==='1.0.0');
  // Verify the actual installed bytes for every archived member, even for
  // the bundled jose dependency. No imports run before this check.
  const sbom=json(join(payload,'sbom.json'));
  for(const entry of sbom.sdk.files)check(fileHash(join(pkg,entry.path))===entry.sha256,'installed_hash');
  run(node,['--input-type=module','-e',"await import('@psina/extensions')"],app);
  run(node,['--input-type=module','-e',[
    'workspace/server.mjs','activity/runtime.mjs','activity/products/index.mjs','messenger/operator.mjs',
    'scripts/operations/recovery.mjs','scripts/operations/upgrade.mjs','files/store.mjs',
  ].map(p=>"await import('./"+p+"')").join(';\n')],payload);
  return {offlineInstall:true,emptyCache:true,sdkFiles:sbom.sdk.files.length,
    sdk:metadata.version,bundled:metadata.dependencies.jose,node:process.version,serviceImports:true};
}

// Run the M19 and M20 test drivers *outside* the signed tree with code, PG,
// scanner, npm runtime and node binary from that tree. Only test helpers and
// the SQL fixtures are supplied by the same checkout as the candidate.
function isolatedLab(dir,work){
  const app=join(work,'lab');
  cpSync(join(dir,'extensions/payload'),app,{recursive:true,errorOnExist:true,force:false});
  const native=join(app,'node_modules/@embedded-postgres',platform,'native');
  cpSync(join(dir,'delivery/postgres'),native,{recursive:true,errorOnExist:true,force:false});
  const {database}=json(join(dir,'delivery/sbom.json'));
  write(join(native,'pg-symlinks.json'),database.aliases);
  for(const name of ['tests/files/ci.mjs','tests/files/storage.mjs','tests/files/fixtures.mjs','tests/files/database.mjs',
    'tests/activity/journal.mjs','scripts/lab-pg.mjs','scripts/operations/rehearsal.mjs']){
    copy(join(root,name),join(app,name));
  }
  const node=join(app,'bin/node'+exe);
  const start=Date.now();
  const env={RUNNER_TEMP:work};
  run(node,['tests/files/ci.mjs','storage'],app,env,420000);
  const files=json(join(work,'a19/storage.json'));
  check(files.commit===commit && files.os===process.platform && files.fenced && files.priorGrantsClosed &&
    files.corruptionDetected && files.withdrawalPreserved && files.verified.verified &&
    files.verified.epoch===2 && files.verified.revoked===2,'file_recovery');
  const filesMs=Date.now()-start;
  stage='journal';
  run(node,['tests/activity/journal.mjs'],app,env);
  const journal=json(join(work,'a20/journal.json'));
  check(journal.commit===commit && journal.os===process.platform && journal.gapRecovered &&
    journal.exitBeforeAck && journal.generationFence && journal.duplicates===0 &&
    journal.resurrections===0,'journal_recovery');
  return {files,filesMs,journal};
}

// The restored consumer stays offline until the independent source has
// resolved a real gap. The source survives, including its on-disk queue.
async function queueRecovery(payload,work){
  const {createJournal,createOutbox}=await import(pathToFileURL(join(payload,'activity/journal.mjs')));
  const binding={studio:'studio',installation:'files-a',project:'tide',source:'files'};
  const event=(n,id,version,verb)=>({schema_major:1,installation_id:'files-a',project_id:'tide',
    event_id:'event-'+n,stream_id:'files-1',sequence:n,object_type:'share',object_id:id,
    object_version:version,kind:'share.'+verb,occurred_at:new Date().toISOString()});
  const first=event(1,'old',1,'created'),withdrawn=event(2,'old',2,'revoked'),live=event(3,'new',1,'created');
  const origin=join(work,'queue.sqlite'),sink=join(work,'sink.sqlite'),image=join(work,'backup.sqlite');
  const restored=join(work,'restored.sqlite');
  let producer,consumer;
  const start=Date.now();
  try{
    producer=new DatabaseSync(origin);
    consumer=new DatabaseSync(sink);
    let outbox=createOutbox(producer),journal=createJournal(consumer);
    outbox.commit(binding,[first]);
    outbox.flush(binding,journal);
    const before=outbox.snapshot(binding);
    assert.deepEqual(journal.list(binding).map(e=>e.object_id),['old']);
    consumer.close();
    copy(sink,image);
    const digest=fileHash(image);
    outbox.commit(binding,[withdrawn,live]);
    producer.close();
    producer=new DatabaseSync(origin);
    outbox=createOutbox(producer);
    assert.equal(outbox.status(binding).pending,2);
    copy(image,restored);
    assert.equal(fileHash(restored),digest);
    consumer=new DatabaseSync(restored);
    journal=createJournal(consumer);
    const gap=journal.accept(binding,[live]); // missed the withdrawal
    assert.ok(gap.reconcile);
    assert.deepEqual(journal.list(binding),[]);
    assert.throws(()=>journal.apply(binding,before),/stale_snapshot/);
    assert.deepEqual(journal.list(binding),[]);
    outbox.ack(binding,gap);
    const current=outbox.snapshot(binding);
    journal.apply(binding,current); // lose the first acknowledgement
    consumer.close();
    consumer=new DatabaseSync(restored);
    journal=createJournal(consumer);
    assert.equal(outbox.flush(binding,journal).pending,0);
    journal.accept(binding,[first,withdrawn,live]);
    assert.throws(()=>journal.apply(binding,before),/stale_snapshot/);
    assert.deepEqual(journal.list(binding).map(e=>e.object_id),['new']);
    return {snapshotBeforeRevoke:true,queued:2,gapDenied:true,staleSnapshotDenied:true,
      receiptRetried:true,restored:1,resurrections:0,elapsedMs:Date.now()-start};
  }finally{
    if(consumer?.isOpen)consumer.close();
    if(producer?.isOpen)producer.close();
  }
}

function coreRecovery(dir,work){
  if(!prior)return {tested:false,reason:'prior_binary_required'};
  check(isAbsolute(prior));
  const target=join(work,'target'),old=join(work,'prior/psina'+exe);
  const candidate=join(target,'debug/psina'+exe);
  copy(prior,old);
  copy(join(dir,'delivery/bin/psina'+exe),candidate);
  copy(join(root,'target/debug/examples/lab-cert'+exe),join(target,'debug/examples/lab-cert'+exe));
  const digest=fileHash(candidate);
  assert.equal(digest,fileHash(join(root,'target/debug/psina'+exe)));
  for(const name of ['backup','launch','operator','recovery','upgrade']){
    const path='scripts/operations/'+name+'.mjs';
    check(fileHash(join(root,path))===fileHash(join(dir,'extensions/payload',path)));
  }
  run(process.execPath,['scripts/test-ops-recovery.mjs'],root,
    {RUNNER_TEMP:work,PSINA_PRIOR:old,CARGO_TARGET_DIR:target},1200000);
  const {os,recovery:r,upgrade:u}=json(join(work,'recovery.json'));
  check(os===process.platform && r.rtoMs>=0 && r.rtoMs<=3600000 && r.rpoMs>=0 && r.rpoMs<=86400000 &&
    r.gapIsolated && r.unsealedIsolated && r.wrongKeyIsolated && r.missingAuthorityIsolated &&
    r.corruptionIsolated && r.sameOwner && r.sameSigningKey && r.previousEpochRejected &&
    r.priorLoginDenied && r.blockedAccountDenied && r.oldTokenDenied && r.revokedAgentDenied &&
    r.serviceDenied && r.rights===0,'recovery');
  const next=u.trials.find(t=>t.mode==='success');
  check(u.priorRevision==='65118f2' && u.trials.length===3 && next?.login &&
    next.sha256===digest && next.downgradeDenied && ['migration','binary'].every(mode=>{
      const t=u.trials.find(t=>t.mode===mode);
      return t?.login && t.dataCompared && t.rollback && t.sha256===fileHash(old);
    }),'upgrade');
  return {tested:true,binarySha256:digest,priorSha256:fileHash(old),schema:next.schema,
    rtoMs:r.rtoMs,rpoMs:r.rpoMs,blockedAccountDenied:true,oldSessionsDenied:true,oldGrantsDenied:true,
    gapIsolated:true,updated:true,downgradeDenied:true,rollback:['migration','binary']};
}

async function main(){
  check(isAbsolute(temp) && /^[a-f0-9]{40}$/.test(commit) && process.getuid?.()!==0,'environment');
  const kit=join(temp,'m22-kit'),out=join(temp,'a22/ops'),payload=join(kit,'extensions/payload');
  mkdirSync(out,{recursive:true});
  const work=mkdtempSync(join(temp,'m22-trial-'));
  try{
    stage='packaging';
    const result=await build(kit);
    stage='corruption';
    const rejected=negatives(kit,result);
    stage='offline';
    const installed=offline(join(payload,'bin/node'+exe),work,payload);
    const sbom=json(join(payload,'sbom.json'));
    const evidence={...result,os:process.platform,rejected,installed,products:sbom.products};
    write(join(out,'package.json'),evidence);
    copy(join(payload,'sbom.json'),join(out,'extensions-sbom.json'));
    copy(join(kit,'delivery/sbom.json'),join(out,'core-sbom.json'));
    copy(join(kit,'extensions/manifest.json'),join(out,'extensions-manifest.json'));
    stage='file_storage';
    const storage=isolatedLab(kit,work);
    stage='queue_restore';
    const queue=await queueRecovery(payload,work);
    stage='core_restore';
    const core=coreRecovery(kit,work);
    stage='recheck';
    assert.deepEqual(JSON.parse(run(process.execPath,[join(kit,'trusted/extensions-verify.mjs'),
      join(kit,'delivery'),join(kit,'extensions'),commit],kit)),result);
    const receipt={commit,platform,manifestSha256:result.manifestSha256,...storage,queue,core,
      unchanged:true,approval:false};
    write(join(out,'restore.json'),receipt);
    console.log(JSON.stringify({commit,platform,manifestSha256:result.manifestSha256,offline:true,
      restoredFiles:true,restoredQueue:true,core:core.tested,publicationApproved:false}));
  }finally{rmSync(work,{recursive:true,force:true,maxRetries:5,retryDelay:200});}
}

try{await main();}
catch(error){
  const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,5).map(x=>x[1]+':'+x[2]);
  const reason=/^[a-z_]{2,45}$/.test(error.message)?error.message:undefined;
  const code=/^[A-Z_]{2,40}$/.test(error.code)?error.code:undefined;
  console.error(JSON.stringify({stage,reason,code,frames}));
  process.exitCode=1;
}
