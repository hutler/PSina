// T227 disposable cross-runner rehearsal. Only fixed-shape digests and
// signed receipts travel via the current Actions run. Never send a backup,
// credential, private key, operator journal, account or filesystem path.
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {createHash,createPublicKey,generateKeyPairSync,randomBytes,sign,verify} from 'node:crypto';
import {existsSync,mkdirSync,readFileSync,renameSync,rmSync,statSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';

const {RUNNER_TEMP:temp,GITHUB_SHA:commit,GITHUB_RUN_ID:run,GITHUB_RUN_ATTEMPT:attempt,
  CUSTODY_OS:os,GITHUB_JOB:job}=process.env;
const dir=join(temp,'cross-gate'),self=fileURLToPath(import.meta.url);
const worker=fileURLToPath(new URL('./witness.mjs',import.meta.url));
const hash=value=>createHash('sha256').update(value).digest('hex');
const hex=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
const counts=[0,4,9,10];
const actions=['enroll','advance','advance','claim','complete','rotate','advance','advance','claim','complete'];
const binding={commit,run,attempt,os};
const identity=hash(randomBytes(32));
const encode=a=>Buffer.from(JSON.stringify(a));
const path=name=>join(dir,name);
function write(name,data){
  writeFileSync(path(name+'.partial'),encode(data),{mode:0o600,flag:'wx'});
  assert.ok(!existsSync(path(name)));
  renameSync(path(name+'.partial'),path(name));
}
function read(file){
  assert.ok(statSync(file).size<=16384);
  return JSON.parse(readFileSync(file,'utf8'));
}
function validate(request,phase){
  assert.deepEqual(request.binding,binding);
  assert.ok(request.phase===phase && hex(request.nonce) && hex(request.source) && hex(request.binary));
  assert.equal(request.rows.length,counts[phase]);
  let previous=null;
  for(const [i,row] of request.rows.entries()){
    const {head:h,scope,target,action}=row;
    assert.equal(action,actions[i]);
    assert.ok(hex(scope) && scope===request.rows[0].scope && row.previous===previous &&
      (target===null || hex(target)) && [h.authority,h.chain,h.key,h.last,h.source].every(hex) &&
      (h.previous===null || hex(h.previous)) && Number.isSafeInteger(h.seq) && Number.isSafeInteger(h.at) &&
      ['writing','sealed','consumed'].includes(h.status));
    assert.deepEqual(Object.keys(row).sort(),['action','head','previous','scope','target']);
    assert.equal(Object.keys(h).sort().join(','),'at,authority,chain,key,last,previous,seq,source,status');
    previous=hash(encode(row));
  }
  return previous;
}
async function wait(name){
  const deadline=Date.now()+12*60000;
  while(Date.now()<deadline){
    if(existsSync(path('failed.json')))throw Error('operator '+read(path('failed.json')).stage);
    if(existsSync(path(name)))return read(path(name));
    await delay(500);
  }
  throw Error('missing peer');
}
function ledger(row){
  const result=spawnSync(process.execPath,['--permission','--allow-fs-read='+path('state'),
    '--allow-fs-write='+path('state'),'--allow-fs-read='+worker,worker],{
    cwd:path('state'),input:encode(row),env:{},timeout:30000,maxBuffer:16384,windowsHide:true});
  const reply=JSON.parse(result.stdout);
  assert.equal(result.status,reply.ok?0:1);
  return reply;
}
function attest(phase){
  assert.equal(job,'witness');
  const request=read(path('in'+phase+'.json'));
  const tip=validate(request,phase);
  const keyFile=path('private.pem');
  if(phase===1){
    mkdirSync(path('state'),{mode:0o700});
    const {privateKey}=generateKeyPairSync('ed25519');
    writeFileSync(keyFile,privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600,flag:'wx'});
    write('node.json',identity);
  }else{
    const prior=read(path('in'+(phase-1)+'.json'));
    assert.equal(request.source,prior.source);
    assert.equal(request.binary,prior.binary);
    assert.deepEqual(request.rows.slice(0,prior.rows.length),prior.rows);
    assert.notEqual(request.nonce,prior.nonce);
  }
  for(const [i,row] of request.rows.entries()){
    if(i<counts[phase-1])continue;
    if(row.action==='claim'){
      assert.equal(ledger({...row,target:row.head.source}).reason,'wrong_target');
      assert.equal(ledger({...row,head:{...row.head,authority:hash('wrong')}}).reason,'not_releasable');
    }
    assert.deepEqual(ledger(row),{ok:true,n:i+1,tip:hash(encode(row))});
    assert.equal(ledger(row).reason,i?'stale_receipt':'already_enrolled');
  }
  const last=request.rows.at(-1);
  assert.deepEqual(ledger({action:'audit',scope:last.scope,previous:tip}),{ok:true,n:counts[phase],tip});
  const key=readFileSync(keyFile);
  const publicKey=createPublicKey(key).export({format:'der',type:'spki'}).toString('base64');
  const receipt={binding,phase,request:hash(encode(request)),tip,witness:read(path('node.json')),publicKey};
  write('answer'+phase+'.json',{receipt,signature:sign(null,encode(receipt),key).toString('base64')});
  if(phase===3)rmSync(keyFile);
}
function confirm(request,answer,pinned){
  const {receipt,signature}=answer;
  assert.ok(hex(receipt.witness) && receipt.witness!==request.source);
  assert.equal(receipt.publicKey,pinned.key);
  assert.equal(receipt.witness,pinned.host);
  const key=createPublicKey({type:'spki',format:'der',key:Buffer.from(pinned.key,'base64')});
  assert.equal(key.asymmetricKeyType,'ed25519');
  assert.ok(verify(null,encode(receipt),key,Buffer.from(signature,'base64')));
  assert.deepEqual(receipt.binding,binding);
  assert.equal(receipt.phase,request.phase);
  assert.equal(receipt.request,hash(encode(request)));
  assert.equal(receipt.tip,validate(request,request.phase));
}
async function operator(){
  let stage='start';
  try{
    const {exerciseCustody}=await import('./chain.mjs');
    const binary=hash(readFileSync('target/debug/psina'+(process.platform==='win32'?'.exe':'')));
    const receipts=[];
    let pinned,previous;
    const result=await exerciseCustody(binary,name=>{stage=name;},async rows=>{
      const phase=receipts.length+1;
      stage='remote_'+phase;
      const request={binding,phase,binary,source:identity,nonce:hash(randomBytes(32)),rows};
      validate(request,phase);
      write('request'+phase+'.json',request);
      const answer=await wait('in'+phase+'.json');
      // The first key is bound by the same-run Actions channel. This is
      // not a separately administered trust anchor.
      pinned??={key:answer.receipt.publicKey,host:answer.receipt.witness};
      assert.throws(()=>confirm({...request,nonce:hash('wrong')},answer,pinned));
      assert.throws(()=>confirm(request,{...answer,signature:''},pinned));
      if(previous)assert.throws(()=>confirm(request,previous,pinned));
      confirm(request,answer,pinned);
      previous=answer;
      receipts.push(answer);
    });
    assert.equal(receipts.length,3);
    write('proof.json',{binding,binary,receipts,result,sharedAdministration:true,
      separateJobs:true,independentCustodian:false,fullStudio:false,approval:false});
  }catch(e){
    write('failed.json',{stage,frames:[...String(e.stack).matchAll(/([a-z-]+\.mjs):(\d+):/g)]
      .slice(0,5).map(m=>m[1]+':'+m[2])});
    process.exitCode=1;
  }
}

async function main(){
  assert.ok(['ubuntu-24.04','windows-2022'].includes(os) && /^[a-f0-9]{40}$/.test(commit) &&
    /^\d+$/.test(run) && /^\d+$/.test(attempt) && process.env.GITHUB_ACTIONS==='true');
  const [mode,n]=process.argv.slice(2),phase=Number(n);
  if(mode==='start'){
    assert.equal(job,'operator');
    mkdirSync(dir,{mode:0o700});
    const child=spawn(process.execPath,[self,'worker'],{stdio:'ignore',windowsHide:true,detached:true});
    child.unref();
    await wait('request1.json');
  }else if(mode==='worker')await operator();
  else{
    assert.ok([1,2,3].includes(phase));
    if(job==='witness' && phase===1)mkdirSync(dir,{mode:0o700});
    const file=join(temp,'inbox'+phase,(job==='witness'?'request':'answer')+phase+'.json');
    write('in'+phase+'.json',read(file));
    if(job==='witness')attest(phase);
    else{
      assert.equal(job,'operator');
      await wait(phase===3?'proof.json':'request'+(phase+1)+'.json');
    }
  }
}

try{await main();}
catch(e){
  const frames=[...String(e.stack).matchAll(/([a-z-]+\.mjs):(\d+):/g)].slice(0,6).map(m=>m[1]+':'+m[2]);
  const failure=existsSync(path('failed.json'))?read(path('failed.json')):undefined;
  console.error(JSON.stringify({frames,failure}));
  process.exitCode=1;
}
