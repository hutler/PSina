// Isolated bridge contract. Only synthetic values, no issuer, store or Shnir process.
import assert from 'node:assert/strict';
import test from 'node:test';
import {bridge,detailScope,scopes} from '../../adapters/shnir/bridge.mjs';

const installation='shnir-tide',project='tide',coordinates={installation,project};
const actor='alice',subject='artist',clientId='shnir-web',issuer='https://issuer.invalid';
const detail={object_type:'project',object_id:project,operation:'detail.read'};
const identity={local_id:actor,principal_id:subject,project_id:project};
const old=scopes(project);
const denied=p=>assert.rejects(p,{code:'denied',message:'Shnir access denied'});

async function fixture(targets=[detail]){
  const trace=[],driver=[];
  const adapter=bridge({...coordinates,async call(op){
    driver.push(op);
    if(op==='sign-in')return {actor,source:'psina',session:'private'};
    if(op==='mode')return {mode:'standalone'};
    return {actor};
  }});
  await adapter.identify('fixture');
  await adapter.link(actor,subject);
  const state={installation,mode:'managed',pendingAck:false,reconcile:false,
    assignments:targets.map((target,i)=>({...identity,...target,local_project:project,
      installation_id:installation,local_role:target.operation,request_id:'fixture-'+i,
      version:1,expires_at:new Date(Date.now()+60000).toISOString()}))};
  const credentials={claims:{sub:subject,azp:clientId,aud:clientId,iss:issuer,
    exp:Math.floor(Date.now()/1000)+60},accessToken:'fixture'};
  const info={sub:subject};
  const control={allowed:true};
  const site={installation,project,local_project:project,local_id:actor,subject,issuer,clientId,
    rp:{async userinfo(token){trace.push('userinfo');return token==='fixture'?info:{};}},
    check:async()=>true,
    async send(){trace.push('machine');return {};},
    client:{state:()=>structuredClone(state),async check(question){
      trace.push(question);
      if(control.offline)throw Error('private upstream diagnostics');
      return control.allowed;
    }}};
  const sign=()=>adapter.signInDetail(site,credentials);
  return {adapter,sign,site,state,credentials,info,control,trace,driver};
}

test('explicit detail checks each read twice, without a legacy session or tokens',async()=>{
  assert.deepEqual(old.map(t=>t.operation),['summary.read','operator','raw.read']);
  assert.deepEqual(detailScope(project),detail);
  const {sign,trace,driver}=await fixture();
  const auth=await sign();
  assert.deepEqual(Object.keys(auth).sort(),['actor','source','withDetail']);
  assert.equal(auth.actor,actor);
  assert.equal(auth.source,'psina');
  for(let i=0;i<2;i++){
    const result=await auth.withDetail(coordinates,async(...args)=>{
      trace.push('read');
      return {severity:'error',args};
    });
    assert.deepEqual(result,{severity:'error',args:[]});
  }
  const check={kind:'human',access_token:'fixture',...identity,...detail};
  assert.deepEqual(trace,['userinfo',check,check,'read',check,check,'read',check]);
  assert.deepEqual(driver,['identify','link']);
});

test('detail and existing human and machine paths stay disjoint',async()=>{
  const {adapter,site,credentials,trace}=await fixture();
  await denied(adapter.signIn(site,credentials));
  await denied(adapter.tool(site,'shnir_detail',{project},{}));
  assert.deepEqual(trace,['userinfo']);
  const legacy=await fixture(old);
  await denied(legacy.sign());
  const both=await fixture([...old,detail]);
  const auth=await both.adapter.signIn(both.site,both.credentials);
  await denied(auth.run('detail.read'));
  await denied(auth.run('detail'));
  await denied(auth.open('/issues/sample'));
  assert.deepEqual(both.driver,['identify','link','sign-in']);
});

test('only the linked human, issuer and relying party may open the capability',async()=>{
  for(const change of [{azp:'other'},{azp:undefined},{aud:['other',clientId]},{iss:'other'},
    {sub:'other'},{kind:'agent'},{kind:'service'},{exp:0}]){
    const f=await fixture();
    Object.assign(f.credentials.claims,change);
    await denied(f.sign());
    assert.deepEqual(f.trace,[]);
  }
  for(const change of [{kind:'agent'},{kind:'service'},{sub:'other'}]){
    const f=await fixture();
    Object.assign(f.info,change);
    await denied(f.sign());
    assert.deepEqual(f.trace,['userinfo']);
  }
});

test('exact installation, project, actor, mode and original grant must still match',async()=>{
  const f=await fixture(),auth=await f.sign();
  let reads=0;
  const read=(where=coordinates)=>auth.withDetail(where,()=>++reads);
  for(const change of [{installation:'other'},{project:'Tide'},{raw:true}])
    await denied(read({...coordinates,...change}));
  for(const [object,changes] of [
    [f.site,{installation:'other',local_project:'other',local_id:'Alice',project:'north',
      subject:'other',issuer:'other',clientId:'other',client:{...f.site.client}}],
    [f.state,{installation:'other',pendingAck:true,reconcile:true,mode:'standalone'}],
    [f.state.assignments[0],{kind:'agent',installation_id:'other',local_project:'other',local_id:'Alice',
      principal_id:'other',project_id:'north',object_id:'Tide',local_role:'operator',
      operation:'raw.read',object_type:'summary',request_id:'new',version:2,expires_at:'expired'}],
  ]){
    for(const [key,value] of Object.entries(changes)){
      const saved=object[key];
      object[key]=value;
      await denied(read());
      object[key]=saved;
    }
  }
  f.control.allowed=false;
  await denied(read());
  f.control.allowed=true;
  f.control.offline=true;
  await denied(read());
  f.control.offline=false;
  await f.adapter.identify('fixture');
  await f.adapter.link(actor,subject);
  await denied(read());
  assert.equal(reads,0);
});

test('local denial, revocation and outages while building a card never return the card',async()=>{
  for(const change of [
    f=>{f.control.allowed=false;},
    f=>{f.control.offline=true;},
    f=>{f.state.assignments.length=0;},
    f=>{f.state.assignments[0].version++;},
    f=>{f.site.local_id='bob';},
    f=>f.adapter.mode('standalone'),
    ()=>{throw Error('private local diagnostics');},
  ]){
    const f=await fixture(),auth=await f.sign();
    let read=false;
    await denied(auth.withDetail(coordinates,async()=>{
      read=true;
      await change(f);
      return {private:'must not escape'};
    }));
    assert.equal(read,true);
  }
});
