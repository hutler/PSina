// A13. Pinned Shnir 4 -> 5. All credentials stay in anonymous pipes or test memory.
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {isDeepStrictEqual as same} from 'node:util';
import {bridge,scopes} from '../adapters/shnir/bridge.mjs';
import {withProduct} from './product-lab.mjs';
import {cli,embed,history,inspect,marker,seed,sha} from './shnir-lab.mjs';

const installation='shnir-tide',project='tide';
const targets=scopes(project),[summary,operator,raw]=targets;
const evidence={revision:'cdb3ba18bc77a2ae24522a9b2268b4616ff817ed',
  commit:process.env.GITHUB_SHA,tree:'f8fe56591d64d9cbd1ab1f1ef05c58d0485dc898',
  patch:sha(readFileSync('adapters/shnir/store.patch')),os:process.platform,node:process.version};
const record=(task,result)=>{
  evidence[task]=result;
  console.log(JSON.stringify({[task]:result}));
};
const locator=(project,event,file)=>'/api/v1/projects/'+project+'/events/'+event+'/attachments/'+file;
const event=()=>({event:marker(),marker:marker()});
const build=()=>({schema_version:1,project_id:project,release:'1.0',build_id:marker(),platform:'windows-x64'});
async function denied(promise) {
  try { await promise; }
  catch(e) {
    assert.ok(e.code==='denied' && ['Shnir denied','Shnir access denied'].includes(e.message));
    return;
  }
  assert.fail('Expected a sanitized denial');
}

function checkSummary(value,f) {
  const serialized=JSON.stringify(value);
  for(const sample of [f.files,f.northEvent]) {
    for(const text of [sample.event,sample.marker,sample['private-dump'],sample['private-log'],
      'private-dump','private-log','/attachments/','http:','https:','content_base64']) {
      assert.ok(!serialized.includes(text),'Unexpected data in summary');
    }
  }
  // An exact schema also rules out unanticipated payloads, paths and metadata.
  assert.ok(same(value,{items:[{severity:'error',count:2}]}),'Only scoped aggregates are safe');
}

async function matrix(site,adapter,f) {
  const checks=[];
  async function row(role,flag) {
    const s=await adapter.signIn(site,await site.login());
    assert.equal(s.actor,'artist');
    assert.equal(s.source,'psina');
    checkSummary(await s.run('summary'),f);
    checkSummary(await s.run('search',{q:'error'}),f);
    checkSummary(await cli(s,'summary'),f);
    await denied(cli(s,'export','--raw'));
    for(const q of [f.files.marker,f.northEvent.marker,'private-dump']) {
      assert.ok(same(await s.run('search',{q}),{items:[]}));
    }
    const csv={csv:'severity,count\nerror,2\n'};
    assert.ok(same(await s.run('export'),csv) && same(await cli(s,'export'),csv));
    for(const op of ['ingest','publish','issue','agent.summary','download','unknown']) {
      await denied(s.run(op));
    }
    await denied(s.run('summary',{project:'north'}));
    await denied(s.run('export',{raw:true}));
    for(const [op,file] of [['dump','private-dump'],['attachment','private-log']]) {
      const event=f.files.event;
      const inspectRaw=async promise=>{
        if(!role || !flag) return denied(promise);
        const data=await promise;
        assert.ok(Object.keys(data).length===1 && Buffer.from(data.content_base64,'base64').toString()===f.files[file]);
      };
      await inspectRaw(s.run(op,{event,file}));
      await inspectRaw(s.open(locator(project,event,file)));
      await inspectRaw(cli(s,op,event,file));
      await inspectRaw(cli(s,'open',locator(project,event,file)));
      await denied(s.run(op,{event:f.northEvent.event,file}));
      await denied(s.open(locator('north',f.northEvent.event,file)));
      await denied(s.open(locator(project,event,file)+'?raw=1'));
      await denied(s.run(op,{event,file,raw:true,operator:true}));
    }
    checks.push({role,flag,raw:role&&flag,direct:role&&flag,cli:role&&flag,otherProject:false});
    return s;
  }
  await site.grant(summary);
  const old=await row(false,false);
  await site.grant(raw);
  await row(false,true);
  await site.revoke(raw);
  await site.grant(operator);
  await row(true,false);
  await site.grant(raw);
  const privileged=await row(true,true);
  const resource={event:f.files.event,file:'private-dump'};
  await denied(old.run('dump',resource));
  await site.revoke(raw);
  await denied(privileged.run('dump',resource));
  await site.grant(raw);
  await denied(privileged.run('dump',resource));
  checkSummary(await privileged.run('summary'),f);
  record('T132',{checks,search:true,export:true,otherProjectDenied:true,oldRawGrantDenied:true});
}

async function machine(site,adapter,f,root) {
  for(const scope of [operator,raw]) await assert.rejects(site.agent(scope));
  const agent=await site.agent(summary,{}, {max_uses:2});
  const proof=agent.proof();
  for(const name of ['shnir_dump','shnir_attachment','shnir_export','shnir_publish','shnir_ingest']) {
    await denied(adapter.tool(site,name,{project},proof));
  }
  await denied(adapter.tool(site,'shnir_summary',{project,raw:true},proof));
  await denied(adapter.tool(site,'shnir_summary',{project:'north'},proof));
  checkSummary(await adapter.tool(site,'shnir_summary',{project},proof),f);
  const status=await agent.status();
  assert.equal(status.uses,1);
  assert.equal(status.decisions.length,1);
  const decision=status.decisions[0];
  assert.ok(decision.outcome==='completed' && decision.late===false);
  assert.equal(inspect(root,"SELECT actor FROM audit WHERE request=? AND action='psina.agent.summary'",
    decision.request_id)[0]?.actor,agent.executor_id);
  await denied(adapter.tool(site,'shnir_summary',{project},proof));
  await agent.revoke();
  await denied(adapter.tool(site,'shnir_summary',{project},agent.proof()));
  return {executor:agent.executor_id,decision:decision.decision_id,rawDenied:true,replayDenied:true};
}

await withProduct(async({lab,db,owner,artists,connect})=>{
  const root=mkdtempSync(join(db.root,'shnir-'));
  const f=await seed(root);
  await embed(root,false,async api=>{
    const {call,local}=api;
    const cookie=s=>local(s,'who',{},project,true);
    const rotate=async(actor_id,role,project='tide',raw=false)=>
      (await local(f.admin,'issue',{actor_id,role,rotate:true,raw,expires:f.expires},project)).token;
    assert.equal(await local(f.admin,'version'),5);
    assert.equal(history(root,f.limit),f.before);
    assert.equal((await cookie(f.opSession)).actor,'artist');
    assert.equal((await cookie(f.otherSession)).actor,'north-reader');
    assert.equal((await cookie(f.adminSession)).actor,'admin');
    const adapter=bridge({installation,project,call});
    await denied(adapter.identify(f.ingest));
    await denied(adapter.identify(f.publisher));
    await denied(adapter.identify(f.reader));
    const site=await connect({installation,kind:'shnir',local_id:'artist',local_project:project,
      targets,adapter,prove:()=>adapter.identify(f.operator),inventory:{authorship:['artist']}});
    await site.setMode('pilot');
    await denied(cookie(f.opSession));
    await denied(local(f.operator,'who'));
    await denied(local(f.agent,'who'));
    assert.equal((await cookie(f.otherSession)).actor,'north-reader');
    await site.setMode('managed');
    await denied(cookie(f.opSession));
    await denied(local(f.operator,'who'));
    await denied(local(f.agent,'who'));
    await denied(local(f.ingest,'session'));
    await denied(local(f.publisher,'session'));
    const login=async()=>adapter.signIn(site,await site.login());
    await denied(login());
    await denied(adapter.signIn(site,await site.login(artists.b)));
    await site.grant(summary);
    const first=await login();
    checkSummary(await first.run('summary'),f);
    const session=inspect(root,"SELECT key_hash,source,actor,subject FROM sessions WHERE source='psina'");
    assert.ok(session.length===1 && session[0].actor==='artist' && session[0].subject===artists.a.id &&
      session[0].key_hash===null && session[0].source==='psina');
    const nextReader=await rotate('north-reader','reader','north');
    await denied(cookie(f.otherSession));
    await denied(local(f.reader,'who'));
    assert.equal((await local(nextReader,'who')).actor,'north-reader');
    assert.equal((await cookie(f.adminSession)).actor,'admin');
    const nextOperator=await rotate('artist','operator',project,true);
    await denied(local(nextOperator,'who'));
    const sender=await rotate('sender','ingest');
    await denied(local(f.ingest,'who'));
    checkSummary(await first.run('summary'),f);
    const deadlines=inspect(root,"SELECT expires FROM keys WHERE role IN ('ingest','publisher')");
    assert.ok(deadlines.length===3 && deadlines.every(k=>k.expires===f.expires));
    await site.revoke(summary);
    await denied(first.run('summary'));
    record('T131',{schema:[4,5],legacy:f.legacy,product:api.sha256,history:f.before,
      actor:first.actor,source:first.source,rotationIsolated:true,technicalDeadlinesUnchanged:true});

    await matrix(site,adapter,f);
    await denied(first.run('summary'));
    const agent=await machine(site,adapter,f,root);
    const beforeBlock=await login();
    const status=async(from,to)=>{
      const result=await db.migrator.query(
        'UPDATE psina.principals SET status=$3,version=version+1 WHERE id=$1 AND status=$2',
        [artists.a.id,from,to]);
      assert.equal(result.rowCount,1);
      await site.sync();
      await denied(beforeBlock.run('summary'));
    };
    await status('active','disabled');
    assert.equal((await artists.a.client.post('sessions')).status,403);
    assert.equal((await local(sender,'ingest',event())).status,202);
    await denied(local(sender,'publish',build()));
    await denied(local(f.publisher,'ingest',event()));
    await denied(local(f.publisher,'download',{event:f.files.event,file:'private-dump'}));
    await denied(local(sender,'download',{event:f.files.event,file:'private-log'}));
    assert.equal((await local(f.publisher,'publish',build())).created,true);
    const publisher=await rotate('build','publisher');
    await denied(local(f.publisher,'publish',build()));
    assert.equal((await local(publisher,'publish',build())).created,true);

    await status('disabled','active');
    await site.clearExpired();
    const client=lab.client('returning');
    const {login:name,password,codes}=artists.a;
    assert.equal((await client.post('login',{login:name,password,code:codes.shift()})).status,200);
    artists.a.client=client;
    await denied(login());
    await site.grant();
    await denied(beforeBlock.run('summary'));
    assert.equal((await (await login()).run('summary')).items[0].count,3);
    if(process.env.PSINA_MAINTENANCE==='1') {
      const {exerciseMaintenance}=await import('./maintenance.mjs');
      await exerciseMaintenance({lab,owner,site});
    }
    const last=await login();
    await site.setMode('standalone');
    await denied(last.run('summary'));
    await denied(local(nextOperator,'who'));
    await denied(local(f.agent,'who'));
    await denied(cookie(f.opSession));
    const recovered=await rotate('artist','operator',project,true);
    assert.equal((await local(recovered,'who')).actor,'artist');
    assert.ok((await local(recovered,'download',{event:f.files.event,file:'private-dump'})).digest===sha(f.files['private-dump']));
    assert.equal((await local(sender,'ingest',event())).status,202);
    assert.equal((await local(publisher,'publish',build())).created,true);
    const after=history(root,f.limit);
    assert.equal(after,f.before);
    record('T133',{agent,ingest:true,publish:true,blockedOperatorDenied:true,newAssignment:true,
      separateServiceKeys:true,rollback:'standalone',historicalActor:'artist',after});
    record('A13',{passed:true,revision:evidence.revision,patch:evidence.patch,historyPreserved:after===f.before});
    if(process.env.RUNNER_TEMP) writeFileSync(join(process.env.RUNNER_TEMP,'shnir.json'),JSON.stringify(evidence,null,2));
  });
},{pilot:true});
