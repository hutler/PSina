// Standalone issuer contract. Only the lab owns the database, port and keys.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {withProduct} from './product-lab.mjs';
import {createSigner} from '../examples/adapter/proof.mjs';
import {request} from 'node:https';

assert.deepEqual(process.argv.slice(2),['--disposable-test']);
const installation='ci-a',project_id='tide',object_id='Tide',ext='smelter.m10.v1';
const matrix={human:['runs.read','logs.read','build.start','build.cancel','build.retry','build.publish','channel.package'],
  agent:['runs.read'],service:['runs.read','build.start'],builder:['channel.package'],
  worker:['worker.claim','worker.submit'],publisher:['delivery.send'],installer:[]};
const params={pipeline_id:randomUUID(),run_id:randomUUID(),attempt_id:randomUUID(),channel:'qa',
  assignment_id:randomUUID(),path:'folder/Tide.zip',size:3,sha256:'b'.repeat(64),target:'qa-sink',
  revision:'c'.repeat(64),fingerprint:'d'.repeat(64)};
const target=(operation,params={})=>({installation,project_id,object_type:'project',object_id,operation,
  params,max_uses:1,seconds:900});
const worker=matrix.worker.map(op=>target(op,{isolation:'isolated'}));
const delivery=target('delivery.send',params),start=target('build.start');
const targets=[...worker,delivery,start].map(({operation,object_id,object_type})=>({operation,object_id,object_type}));

await withProduct(async({lab,connect,owner,artists})=>{
  const pem=k=>readFileSync(join(lab.db.root,'tls',k+'.pem'));
  function post(body,peer='a',suffix='/'+ext){
    return new Promise((resolve,reject)=>{
      const req=request(lab.adapterBase+'/adapter/'+installation+suffix,{method:'POST',agent:false,
        ca:lab.ca,cert:pem(peer+'-cert'),key:pem(peer+'-key'),minVersion:'TLSv1.3',
        headers:{'Content-Type':'application/json'},signal:AbortSignal.timeout(15000)},async res=>{
        try{
          let data='';
          for await(const part of res)data+=part;
          resolve({status:res.statusCode,body:JSON.parse(data)});
        }catch{reject(Error('response'));}
      });
      req.on('error',reject);req.end(JSON.stringify(body));
    });
  }
  async function deny(command){
    const res=await command;
    assert.equal(res.status,403);
    assert.deepEqual(res.body,{error:'denied'});
  }
  const capabilities=async()=>{
    const {generation,sequence}=site.client.state();
    const msg={action:'capabilities',installation,extension:ext,generation,sequence};
    const reply=await post(msg);
    assert.equal(reply.status,200);
    assert.deepEqual(reply.body,{...msg,contract_version:1,capability_version:1,operation_matrix:matrix});
    return msg;
  };
  const modes=[];
  const site=await connect({installation,kind:'smelter',local_id:'art',local_project:object_id,
    targets,prove:async()=>'art',adapter:{async link(){},async mode(value){await capabilities();modes.push(value);}}});
  await site.sync();
  const old=await capabilities();
  await deny(post(old,'b'));
  await deny(post({...old,schema_version:1}));
  await deny(post({...old,installation:'ci-b'}));
  await deny(post(old,'a',''));
  await site.setMode('pilot');
  await deny(post(old));
  await site.setMode('managed');
  assert.deepEqual(modes,['pilot','managed']);
  await capabilities();

  async function cmd(action,args,status=200,actor=owner){
    const res=await actor.client.post('machine',{action,...args});
    assert.equal(res.status,status,action);
    return res.body;
  }
  async function register(kind){
    const signer=createSigner();
    const {executor_id,version,challenge}=await cmd('register',{kind,owner:owner.id,public_key:signer.public_key});
    const ref={executor_id,version};
    const prove=signer.sign({action:'prove-key',installation,...ref,challenge});
    assert.equal((await site.send({action:'machine',proof:prove})).ok,true);
    const issue=(targets,status)=>cmd('issue',{...ref,confirm:true,targets,idempotency_key:randomUUID()},status);
    async function use(grant,action='reserve',request_id=randomUUID(),change={}){
      const {operation,object_type,object_id,project_id,params,grant_id,generation}=grant;
      const proof=signer.sign({...ref,operation,object_type,object_id,project_id,params,grant_id,
        generation,installation,action,request_id,...change});
      return site.send({action:'machine',proof});
    }
    return {ref,issue,use};
  }
  const revoke=({grant_id,generation})=>cmd('revoke',{grant_id,generation});
  await cmd('register',{kind:'worker',owner:artists.a.id,public_key:createSigner().public_key},403,artists.a);
  const w=await register('worker'),pub=await register('publisher'),svc=await register('service');
  for(const bad of [[worker[0]],[worker[1],worker[1]],[worker[0],{...worker[1],max_uses:2}],
    [worker[0],{...worker[1],params:{isolation:'trusted'}}],[start],[delivery]])await w.issue(bad,403);
  for(const kind of ['builder','installer','agent']){
    const legacy=await register(kind);
    await legacy.issue(worker,403);
    await legacy.issue([delivery],403);
  }
  await svc.issue(worker,403);
  await svc.issue([delivery],403);
  await pub.issue(worker,403);
  const pair=await w.issue(worker);
  assert.equal(pair.grants.length,2);
  const [claim,submit]=pair.grants;
  let first;
  for(const g of pair.grants){
    const r=await w.use(g);
    first??=r.payload.request_id;
    assert.ok(r.ok && r.job_id===pair.job_id && r.kind==='worker');
    assert.equal((await w.use(g,'continue',r.payload.request_id)).ok,true);
  }
  await revoke(submit);
  assert.equal((await w.use(claim,'continue',first)).ok,false);
  const larger=await w.issue(worker.map(t=>({...t,max_uses:2})));
  assert.equal((await w.use(larger.grants[0])).ok,true);
  await revoke(larger.grants[1]);
  assert.equal((await w.use(larger.grants[0])).ok,false);
  for(const bad of [{...delivery,max_uses:2},{...delivery,object_id:'tide'},...[
    {channel:'prod'},{sha256:'bad'},{path:'../private'},{unexpected:true},{size:-1}
  ].map(change=>({...delivery,params:{...params,...change}}))]) await pub.issue([bad],403);
  const {grants:[send]}=await pub.issue([delivery]);
  assert.equal((await pub.use(send,'reserve',randomUUID(),{params:{...params,target:'qa-other'}})).ok,false);
  assert.equal((await pub.use(send)).ok,true);
  assert.equal((await pub.use(send)).ok,false);
  const {grants:[g]}=await svc.issue([start]);
  const decision=await svc.use(g);
  assert.ok(decision.ok && decision.kind==='service');
  const {grant_id,generation,executor_id}=g;
  const {decision_id,payload:{request_id}}=decision;
  const receipt_id=randomUUID();
  const origin={action:'origin-check',installation,project_id,executor_id,grant_id,decision_id,request_id,receipt_id};
  await deny(post(origin));
  assert.equal((await site.send({action:'machine-result',decision_id,request_id,receipt_id,outcome:'completed'})).ok,true);
  const before=await cmd('status',{grant_id});
  for(let n=0;n<2;n++){
    const response=await post(origin);
    assert.equal(response.status,200);
    const {ttl_ms,...rest}=response.body;
    assert.ok(ttl_ms>0 && ttl_ms<=5000);
    assert.deepEqual(rest,{...origin,generation,allowed:true});
  }
  assert.deepEqual(await cmd('status',{grant_id}),before);
  for(const field of Object.keys(origin))await deny(post({...origin,[field]:randomUUID()}));
  await deny(post(origin,'b'));
  await revoke(g);
  await deny(post(origin));
  console.log(JSON.stringify({contract:ext,capabilities:true,worker:true,publisher:true,origin:true,synthetic:true}));
});
