import assert from 'node:assert/strict';
import {mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {channel,createPortal} from '../../activity/portal.mjs';
import {types,validateEvent} from '../../activity/contract.mjs';
import {fixture} from './fixture.mjs';
const bindings=Object.keys(types).map(source=>({studio:'studio',project:'tide',installation:source+'-a',source}));
const binding=bindings[0], installations=bindings.map(b=>b.installation);
let active=true,clock=0,generation=1;
const ctx={studio:'studio',project:'tide',person:'anna',session:'session-1',installations,live:()=>active};
const event=validateEvent({schema_major:1,project_id:'tide',installation_id:binding.installation,
  event_id:'e-1',stream_id:'s1',sequence:1,object_type:'share',object_id:'a',object_version:1,
  kind:'share.created',occurred_at:new Date().toISOString()},binding);
const product={binding,generation:()=>generation,resolve:async()=>['e-1']};
const c=channel(product,()=>clock);
const issue=()=>c.issue(ctx,'read',[event]);
const signal=AbortSignal.timeout(15000);
const use=(cap,change={},receiver=c,op='read',e=event)=>receiver.consume(cap,{...ctx,...change},op,[e],signal);
const token=issue();
assert.deepEqual(await use(token),[event]);
await assert.rejects(use(token));
for(const delta of [{studio:'other'},{person:'ilya'},{session:'session-2'},{project:'north'},{installations:[]}]){
  const cap=issue();
  await assert.rejects(use(cap,delta));
  await assert.rejects(use(cap));
}
await assert.rejects(use(issue(),{},channel({...product,binding:bindings[1]})));
await assert.rejects(use(issue(),{},c,'open'));
await assert.rejects(use(issue(),{},c,'read',Object.freeze({...event,event_id:'e-2'})));
const old=issue();generation++;
await assert.rejects(use(old));
const expires=issue();clock+=30000;
await assert.rejects(use(expires));
const revoked=issue();active=false;
await assert.rejects(use(revoked));
active=true;
const slow=createPortal({journal:{list:()=>[event]},sources:[{binding,
  resolve:async()=>new Promise(resolve=>setTimeout(()=>resolve(['e-1']),100))}],timeout:30});
assert.equal((await slow.page(ctx)).total,0);
const forged=createPortal({journal:{list:()=>[event]},sources:[{binding,resolve:async()=>['e-1','unexpected']}]});
assert.equal((await forged.page(ctx)).total,0);
const raced=createPortal({journal:{list:()=>[event]},sources:[{binding,resolve:async()=>{active=false;return ['e-1'];}}]});
await assert.rejects(raced.page(ctx));
active=true;
// Predetermined matrix. This fixture has two different audiences for every source.
const time=new Date().toISOString();
const grants=installations.flatMap(installation=>['anna','ilya'].map(person=>({
  installation,id:'private-'+person,time,person})));
const env=fixture({bindings,grants});
try{
  const {activity}=env;
  const first=await activity.page(ctx,{limit:2});
  assert.equal(first.total,5);
  assert.deepEqual(first.counts,{files:1,shnir:1,potask:1,smelter:1,lode:1});
  assert.ok(first.next);
  for(const delta of [{session:'other'},{studio:'another'},{person:'ilya'},{project:'north'}]){
    await assert.rejects(activity.page({...ctx,...delta},{limit:2,cursor:first.next}));
    await assert.rejects(activity.open({...ctx,...delta},first.items[0].id));
  }
  await assert.rejects(activity.page(ctx,{source:'files',limit:2,cursor:first.next}));
  await assert.rejects(activity.page(ctx,{limit:51}));
  assert.equal((await activity.page({...ctx,installations:[]})).total,0);
  const all=await activity.page(ctx);
  for(const b of bindings){
    const card=all.items.find(x=>x.source===b.source);
    assert.deepEqual((await activity.page(ctx,{source:b.source})).items,[card]);
    assert.equal((await activity.open(ctx,card.id)).installation,b.installation);
    env.revoke(b.installation,'private-ilya');
    assert.deepEqual(await activity.page(ctx),all);
  }
  assert.ok(!JSON.stringify(all).includes('private'));
  env.offline('shnir-a',true);
  const partial=await activity.page(ctx);
  assert.equal(partial.total,4);
  assert.ok(!JSON.stringify(partial).includes('shnir'));
  await assert.rejects(activity.page(ctx,{limit:2,cursor:first.next}));
  env.offline('shnir-a',false);
  assert.deepEqual(await activity.page(ctx),all);
  for(const item of all.items){
    env.revoke(item.source+'-a','private-anna');
    await assert.rejects(activity.open(ctx,item.id));
  }
  assert.deepEqual(await activity.page(ctx),{items:[],total:0,counts:{},next:null});
}finally{env.close();}
const dir=join(process.env.RUNNER_TEMP,'a20');
mkdirSync(dir,{recursive:true});
const report={test:'T203',commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,
  oneTime:true,revoked:true,expired:true,foreignDenied:true,sourceTimeout:true,
  matrix:10,foreignIds:0,hiddenChanges:0,duplicateCards:0,staleCursorDenied:true};
writeFileSync(join(dir,'visibility.json'),JSON.stringify(report));
console.log(JSON.stringify(report));
