// Standalone rehearsal on the disposable withProduct database only. No path
// or connection string is accepted. Uses the candidate migration from this isolated checkout.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {createSigner} from '../../examples/adapter/proof.mjs';
import {bridge,detailScope,scopes} from '../../adapters/shnir/bridge.mjs';
import {withDetailProduct} from './lab.mjs';
import {installation,project,detail} from './contract.mjs';

assert.deepEqual(process.argv.slice(2),['--disposable-test']);
const old=scopes(project);

async function rejectMachine(site,kind,actor,contact){
  const key=createSigner();
  const response=await actor.client.post('machine',{action:'register',kind,owner:contact.id,public_key:key.public_key});
  assert.equal(response.status,200);
  const {executor_id,version,challenge}=response.body;
  const proof=key.sign({action:'prove-key',installation,executor_id,version,challenge});
  assert.equal((await site.send({action:'machine',proof})).ok,true);
  const request={action:'issue',executor_id,version,targets:[{...detail,installation,project_id:project,
    params:{},max_uses:1,seconds:60}],confirm:true,idempotency_key:randomUUID()};
  assert.equal((await actor.client.post('machine',request)).status,403);
}

await withDetailProduct(async({connect,db,owner,artists})=>{
  const local_id='artist';
  const bind=(id,peerName)=>connect({installation:id,peerName,kind:'shnir',local_id,local_project:project,targets:[...old,detail],
    prove:async()=>local_id,adapter:{async link(id,subject){assert.equal(id,local_id);assert.equal(subject,artists.a.id);},
      async mode(mode){assert.ok(['pilot','managed'].includes(mode));}}});
  const site=await bind(installation,'a');
  const other=await bind('shnir-isolation','b');
  assert.notEqual(site.clientId,other.clientId);
  assert.equal(site.subject,other.subject);
  const foreign=await other.login();
  await assert.rejects(db.migrator.query(`INSERT INTO psina.access_targets
    (installation_id,project_id,object_type,object_id,operation,local_role)
    VALUES ($1,$2,'project','north','detail.read','detail.read')`,[installation,project]),{code:'23514'});
  for(const [object,role] of [['Tide','detail.read'],[project,'operator'],[project,null]]){
    await assert.rejects(db.migrator.query(`INSERT INTO psina.access_targets
      (installation_id,project_id,object_type,object_id,operation,local_role)
      VALUES ($1,$2,'project',$3,'detail.read',$4)`,[installation,project,object,role]),{code:'23514'});
  }
  await site.setMode('pilot');
  await site.setMode('managed');
  assert.deepEqual(detailScope(project),detail);
  const credentials=await site.login();
  const {accessToken}=credentials;
  const app=bridge({installation,project,async call(op){
    assert.ok(['identify','link'].includes(op));
    return {actor:local_id};
  }});
  await app.identify('synthetic');
  await app.link(local_id,site.subject);
  const denied={code:'denied'};
  await assert.rejects(app.signInDetail(site,credentials),denied);
  const check=target=>site.check(accessToken,target);
  assert.equal(await check(detail),false);
  await site.grant(detail);
  assert.equal(await check(detail),true);
  for(const scope of old)assert.equal(await check(scope),false);
  await assert.rejects(app.signInDetail(site,foreign),denied);
  const session=await app.signInDetail(site,credentials);
  const ref={installation,project};
  const read=()=>session.withDetail(ref,async()=>({id:'synthetic'}));
  assert.deepEqual(await read(),{id:'synthetic'});
  assert.equal(await site.check((await site.login(artists.b)).accessToken,detail),false);
  assert.equal(await site.check(foreign.accessToken,detail),false);
  site.replaceTransport('b');
  try{await assert.rejects(check(detail),e=>[401,403].includes(e.status));}
  finally{site.replaceTransport('a');}
  assert.equal(await check(detail),true);
  const state=site.client.state();
  const query={action:'check',access_token:accessToken,principal_id:site.subject,local_id,project_id:project,
    ...detail,sequence:state.sequence,generation:state.generation};
  const answer=await site.send(query);
  assert.equal(answer.allowed,true);
  assert.equal(answer.read,false);
  assert.equal(answer.ttl_ms,0);
  for(const change of [{object_id:'north'},{project_id:'north'},{object_type:'summary'},{local_id:'Artist'}])
    assert.equal((await site.send({...query,...change})).allowed,false);
  await rejectMachine(site,'agent',artists.a,artists.a);
  await rejectMachine(site,'service',owner,artists.a);
  await assert.rejects(session.withDetail(ref,async()=>{
    await site.revoke(detail,{offline:true});
    return {id:'must-not-escape'};
  }),denied);
  assert.equal(await check(detail),false);
  await site.sync();
  assert.equal(await check(detail),false);
  await site.grant(old);
  for(const scope of old)assert.equal(await check(scope),true);
  assert.equal(await check(detail),false);
  await site.grant(detail);
  assert.equal(await check(detail),true);
  // A fresh grant cannot resurrect an existing detail session.
  await assert.rejects(read(),denied);
  const again=await app.signInDetail(site,credentials);
  await site.rp.revoke(accessToken);
  await assert.rejects(again.withDetail(ref,async()=>({id:'synthetic'})),denied);
  assert.equal(await check(detail),false);
  await site.sync();
  assert.equal(await check(detail),false);
  console.log(JSON.stringify({fixture:'PSina-zmj',issuer:true,synthetic:true,shnir:false,acceptance:false}));
});
