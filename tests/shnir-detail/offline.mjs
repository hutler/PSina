// No network, issuer, database server or product credentials. The only persisted
// assignments live in an ephemeral SQLite fixture for the actual M06 client.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {Adapter} from '../../examples/adapter/client.mjs';
import {bridge,scopes} from '../../adapters/shnir/bridge.mjs';
import {installation,project,detail} from './contract.mjs';

const old=scopes(project);
const identity={principal_id:'artist',local_id:'alice',project_id:project};
const question={...identity,...detail,kind:'human',access_token:'synthetic'};
const assignment=target=>({...identity,...target,request_id:randomUUID(),version:1,
  local_project:project,local_role:target.operation,expires_at:new Date(Date.now()+60000).toISOString()});

async function fixture(t,targets){
  const root=mkdtempSync(join(tmpdir(),'psina-h0q-'));
  let adapter;
  t.after(()=>{
    try{adapter?.close();}
    finally{rmSync(root,{recursive:true,force:true,maxRetries:3});}
  });
  const state={online:true,allow:true,acl:true,cacheable:false,calls:0};
  const frame={schema_version:1,installation,sequence:0,generation:1,event_id:null,assignments:[],
    pending:[],mode:'standalone',pilot:[],inventory_id:null};
  adapter=new Adapter({file:join(root,'isolated.db'),installation,users:['alice'],
    exceptions:['local-recovery'],authorship:['alice'],verifyRecovery:async p=>p==='fixture',
    accepts:r=>r.local_project===project && r.object_id===project && r.local_role===r.operation,
    authorize:()=>state.acl,
    async post(body){
      if(body.action==='inventory' || body.action==='ack')return {ok:true};
      if(body.action==='snapshot' || body.action==='poll')return {...structuredClone(frame),snapshot:body.action==='snapshot'};
      assert.equal(body.action,'check');
      state.calls++;
      if(!state.online)throw Error('offline');
      return {allowed:state.allow && body.access_token===question.access_token,
        read:state.cacheable,ttl_ms:state.cacheable?60000:0,sequence:frame.sequence,generation:frame.generation};
    }});
  for(const mode of ['pilot','managed']){
    const inventory=await adapter.inventory('fixture');
    Object.assign(frame,{mode,sequence:frame.sequence+1,generation:frame.generation+1,
      pilot:mode==='pilot'?['alice']:[],event_id:randomUUID(),inventory_id:inventory.inventory_id,
      assignments:mode==='managed'?targets.map(assignment):[]});
    await adapter.sync();
  }
  return {state,check:override=>adapter.check({...question,...override})};
}

test('legacy Shnir methods expose neither detail nor a machine tool for it',async()=>{
  assert.deepEqual(old.map(t=>t.operation),['summary.read','operator','raw.read']);
  const calls=[];
  const app=bridge({installation,project,async call(op){
    calls.push(op);
    if(op==='sign-in')return {actor:'alice',source:'psina',session:'fixture'};
    return {actor:'alice'};
  }});
  await app.identify('fixture');
  await app.link('alice','artist');
  const assignments=[...old,detail].map(assignment);
  const site={...identity,installation,project,local_project:project,subject:'artist',clientId:'shnir-web',
    client:{state:()=>({assignments})},
    rp:{userinfo:async()=>({sub:'artist'})},check:async()=>true};
  const creds={claims:{sub:'artist',azp:'shnir-web',exp:Math.floor(Date.now()/1000)+60},accessToken:'fixture'};
  await assert.rejects(app.signIn(site,{...creds,claims:{...creds.claims,azp:'other'}}),{code:'denied'});
  const session=await app.signIn(site,creds);
  await assert.rejects(session.run('detail',{issue:'sample'}),{code:'denied'});
  await assert.rejects(session.open('/issues/sample'),{code:'denied'});
  await assert.rejects(app.tool(site,'shnir_detail',{project},{}),{code:'denied'});
  assert.deepEqual(calls,['identify','link','sign-in']);
});

test('other Shnir operations combined cannot stand in for detail',async t=>{
  const {state,check}=await fixture(t,old);
  assert.equal(await check(),false);
  assert.equal(state.calls,0);
});

test('isolated detail is human-only, exact, online and never implies another operation',async t=>{
  const {state,check}=await fixture(t,[detail]);
  for(const change of [...old,{kind:'service'},{kind:'agent'},{project_id:'north'},
    {object_id:'Tide'},{object_type:'summary'},{principal_id:'other'},{local_id:'bob'},
    {installation:'shnir-test'},{installation:'crash-a'}])assert.equal(await check(change),false);
  assert.equal(state.calls,0);
  assert.equal(await check(),true);
  state.online=false;
  assert.equal(await check(),false);
  state.online=true;
  state.allow=false;
  assert.equal(await check(),false);
  state.allow=true;
  assert.equal(await check({access_token:'foreign'}),false);
  state.cacheable=true;
  assert.equal(await check(),false);
  state.cacheable=false;
  state.acl=false;
  assert.equal(await check(),false);
  assert.equal(state.calls,5);
});
