// T165. One real PSina subject, four separate RP clients and peer certificates.
// An approved reader obtains the source first. A distinct authorized publisher
// then imports its native Smelter result. No store is written through SQL.
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {isDeepStrictEqual as same} from 'node:util';
import {scope} from '../adapters/lode/work.mjs';
import {bridge as taskBridge} from '../adapters/potask/bridge.mjs';
import {bridge as buildBridge} from '../adapters/smelter/bridge.mjs';
import {bridge as reportBridge,scopes} from '../adapters/shnir/bridge.mjs';
import {access} from './access-lab.mjs';
import {commitTask,packageEvidence,publishSummary} from './ecosystem-links.mjs';
import {target,adjacent} from './lode-depot.mjs';
import {bin,lodeServer} from './lode-server.mjs';
import {withTasks} from './pilot-tasks.mjs';
import {withProduct} from './product-lab.mjs';
import {hash,launch,seed as seedBuild} from './smelter-store.mjs';
import {embed,history,seed as seedReport} from './shnir-lab.mjs';

const fileHash=path=>hash(readFileSync(path));
const exe=process.platform==='win32'?'.exe':'';
const {RUNNER_TEMP,ECOSYSTEM_OS,ECOSYSTEM_CANDIDATE,GITHUB_SHA}=process.env;
assert.equal(ECOSYSTEM_OS,process.platform==='win32'?'windows-2022':'ubuntu-24.04');
assert.ok(ECOSYSTEM_CANDIDATE && GITHUB_SHA && RUNNER_TEMP);
const psinaSha256=fileHash('target/debug/psina'+exe);
const fixtures=JSON.parse(readFileSync(join(RUNNER_TEMP,'ecosystem-fixtures.json'),'utf8'));
assert.equal(Object.keys(fixtures).length,2);
for(const [path,{original,modified}] of Object.entries(fixtures)) {
  assert.notEqual(original,modified);
  assert.equal(fileHash(path),modified);
}
const redirect=port=>'https://127.0.0.1:'+port+'/callback';
const denied=[];
async function reject(name,operation,code='denied') {
  if(code) await assert.rejects(operation,{code});
  else await assert.rejects(operation);
  denied.push(name);
}

async function approve({owner,product,project,artists},profile,selections) {
  const subject=artists.a.id;
  const rules=selections.map(([s,t])=>({...t,product:s.kind,installation_id:s.installation,days:2}));
  const {version}=await access(owner,'publish',{project,profile,expected:0,rules});
  const expires=new Date(Date.now()+86400000).toISOString();
  const {requests,batch_id}=await access(owner,'draft',{project,profile,version,subject,teams:[],expires});
  assert.equal(requests.length,2);
  for(let r of requests) {
    for(const [actor,action] of [[owner,'submit'],[owner,'lead'],[product,'owner']]) {
      r=await access(actor,action,{id:r.id,expected:r.version});
    }
  }
  for(const [site] of selections) await site.sync();
  const {rights}=await access(owner,'matrix',{project,subject});
  const grants=rules.map(t=>{
    const candidates=rights.filter(r=>r.installation_id===t.installation_id && r.operation===t.operation &&
      r.object_type===t.object_type && r.object_id===t.object_id && requests.some(q=>q.id===r.request_id));
    assert.equal(candidates.length,1,t.operation);
    const [r]=candidates;
    assert.ok(r.id && r.principal_id===subject && r.project_id===project && r.status==='confirmed' &&
      r.lead_id===owner.id && r.owner_id===product.id);
    return {...t,grant:r.id,request:r.request_id,lead:r.lead_id,approver:r.owner_id};
  });
  return {profile,version,batch_id,grants};
}

async function checkSession(ctx,pairs) {
  const {artists,db,owner,project}=ctx;
  const actor=artists.a;
  const devices=await actor.client.post('sessions',{});
  assert.equal(devices.status,200);
  const current=devices.body.devices.filter(d=>d.current);
  assert.equal(current.length,1);
  const sids=pairs.map(([,login])=>login.claims.sid);
  const clients=pairs.map(([site,login])=>{
    assert.ok(login.claims.sub===actor.id && login.claims.azp===site.clientId && login.claims.iss===ctx.lab.base);
    return site.clientId;
  });
  assert.equal(new Set(clients).size,4);
  const {rows}=await db.migrator.query(`SELECT client_id FROM psina.oidc_grants
    WHERE sid=ANY($1::uuid[]) AND session_id=$2 AND principal_id=$3
      AND revoked_at IS NULL AND expires_at>clock_timestamp()`,[sids,current[0].id,actor.id]);
  assert.deepEqual(rows.map(r=>r.client_id).sort(),clients.sort());
  const {rights}=await access(owner,'matrix',{project,subject:actor.id});
  assert.deepEqual(rights.map(r=>r.operation).sort(),['channel.package','revision.read','summary.read','team.tasks']);
  const links=[],crossClient=[];
  for(const [site,login] of pairs) {
    const [right]=rights.filter(r=>r.installation_id===site.installation);
    assert.ok(await site.check(login.accessToken,right));
    for(const [other,foreign] of pairs) {
      if(site===other) continue;
      assert.equal(await site.check(foreign.accessToken,right),false,'OIDC audience confusion');
      crossClient.push({from:other.kind,to:site.kind,operation:right.operation});
    }
    const {rowCount}=await db.migrator.query(`SELECT 1 FROM psina.links
      WHERE id=$1 AND principal_id=$2 AND installation_id=$3 AND local_id=$4 AND status='active'`,
    [site.link_id,actor.id,site.installation,site.local_id]);
    assert.equal(rowCount,1);
    links.push({product:site.kind,installation:site.installation,local:site.local_id,id:site.link_id});
  }
  assert.equal(crossClient.length,12);
  return {links,crossClient};
}

async function lineage(ctx,server,store) {
  const {db,connect,artists}=ctx;
  const {f,api,login,manifest}=store;
  const fixture=await commitTask(server,store);
  const pt=taskBridge({installation:'potask-sq',call:api.bridge,team_id:f.team});
  const team={object_type:'team',object_id:f.team,operation:'team.tasks'};
  const taskSite=await connect({kind:'potaskuha',peerName:'a',installation:'potask-sq',redirectUri:redirect(8441),
    local_id:f.owner,local_project:f.project,adapter:pt,prove:async()=>pt.identify(await login()),
    targets:[team,{object_type:'task',object_id:f.task.id,operation:'task.propose'}],
    inventory:{authorship:[f.owner,f.agent]}});
  const revision={object_type:'revision',object_id:'rev2',operation:'revision.read'};
  const {adapter,installation,local_id,prove}=server;
  const sourceSite=await connect({kind:'lode',peerName:'b',installation,redirectUri:redirect(8442),
    local_id,local_project:'game',adapter,prove,targets:[revision,
      {object_type:'revision',object_id:'rev2',operation:'shelf.propose'}]});
  sourceSite.loginTarget=revision;
  store.checkSnapshot();
  await taskSite.setMode('pilot');
  await sourceSite.setMode('pilot');
  await reject('POTaskUHA local password',login(),'unauthenticated');
  await reject('Lode local password',server.login(),null);
  const first=await approve(ctx,'source-review',[[taskSite,team],[sourceSite,revision]]);
  const taskIdentity=await taskSite.login();
  const user=await pt.signIn(taskSite,taskIdentity);
  const taskRead=()=>user.run('task.get',{task_id:f.task.id});
  const card=await taskRead();
  assert.ok(card.id===fixture.source.id && card.key===fixture.source.key && card.revision===fixture.source.revision &&
    card.assignee_id===fixture.author);
  await store.checkNorth(user);
  await reject('POTaskUHA other team',user.run('task.get',{task_id:f.other.id}),'not_found');
  await reject('POTaskUHA hidden attachment',user.run('attachment.get',{task_id:f.task.id,
    attachment_id:f.hidden.id}),'not_found');
  assert.equal(await taskSite.check(taskIdentity.accessToken,taskSite.targets[1]),false);
  await reject('POTaskUHA proposal without grant',user.run('proposal.create',{task_id:card.id}));

  const sourceIdentity=await sourceSite.login();
  const local=await adapter.signIn(sourceSite,sourceIdentity);
  assert.equal(local.principal.name,server.userName);
  const reader=scope({adapter,installation,project:ctx.project,send:sourceSite.send,
    objects:new Map([['rev2',target]]),executors:new Map()});
  const read=()=>reader.read(local.token,'rev2',target);
  const seen=await read();
  assert.ok(seen.revision===target.revision && seen.path===target.path && seen.object_id && seen.receipt_id);
  const content=Buffer.from(seen.prefix_base64,'base64');
  assert.equal(content.length,seen.size);
  assert.deepEqual(JSON.parse(content.toString()),fixture.source);
  await reject('Lode adjacent file',reader.read(local.token,'rev2',adjacent),null);
  await reject('Lode adjacent revision',reader.read(local.token,'rev2',{...target,revision:3}),null);
  assert.ok([401,403,404].includes((await server.api('/depots/north/branches',{token:local.token})).status));
  assert.equal(await sourceSite.check(sourceIdentity.accessToken,sourceSite.targets[1]),false);
  denied.push('Lode north','Lode shelf');
  const source={...target,object:seen.object_id,sha256:hash(content),receipt:seen.receipt_id,
    author:local_id,history:fixture.history};
  const expected=JSON.stringify({task:fixture.source,object:source.object,revision:source.revision,sha256:source.sha256});
  let sm;
  process.env.ECOSYSTEM_PACKAGE=expected;
  try {sm=seedBuild(db.root);} finally {delete process.env.ECOSYSTEM_PACKAGE;}
  const root=mkdtempSync(join(db.root,'reports-'));
  const sh=await seedReport(root);
  const host=launch(sm.root);
  try {
    return await embed(root,false,async reports=>{
      assert.equal(await reports.local(sh.admin,'version'),5);
      assert.equal(history(root,sh.limit),sh.before);
      const project=ctx.project;
      const credential=randomBytes(32).toString('hex');
      const build=buildBridge({installation:'smelter',call:host.call,accounts:new Map([
        ['art',{project,digest:hash(credential),rights:['channel.package'],channels:['qa']}]
      ])});
      const qa={object_type:'channel',object_id:'qa',operation:'channel.package'};
      const buildSite=await connect({kind:'smelter',peerName:'c',installation:'smelter',local_id:'art',
        local_project:project,redirectUri:redirect(8443),adapter:build,prove:()=>build.identify(credential),
        targets:[qa,{...qa,object_id:'release-candidate'},
          {object_type:'project',object_id:project,operation:'build.publish'}]});
      const errors=reportBridge({installation:'shnir-tide',project,call:reports.call});
      const reportSite=await connect({kind:'shnir',peerName:'d',installation:'shnir-tide',local_id:'artist',
        local_project:project,redirectUri:redirect(8444),adapter:errors,prove:()=>errors.identify(sh.operator),
        targets:scopes(project),inventory:{authorship:['artist']}});
      for(const site of [buildSite,reportSite]) {
        await site.setMode('pilot');
        await site.setMode('managed');
      }
      await reject('Smelter group key',host.call({op:'shared',token:sm.token('publisher')}));
      await reject('Shnir local operator',reports.local(sh.operator,'who'));
      const second=await approve(ctx,'qa-review',[[buildSite,qa],[reportSite,reportSite.targets[0]]]);
      const buildIdentity=await buildSite.login(),reportIdentity=await reportSite.login();
      const session=await build.signIn(buildSite,buildIdentity);
      const summary=await errors.signIn(reportSite,reportIdentity);
      const clients=[[taskSite,taskIdentity],[sourceSite,sourceIdentity],[buildSite,buildIdentity],
        [reportSite,reportIdentity]];
      const {links,crossClient}=await checkSession(ctx,clients);
      const entry=await session.run('head',{channel:'qa'});
      const location={channel:'qa',event:entry.event,attempt:entry.attempt,run:entry.run,sha256:entry.sha256};
      const chunks=[];
      for await(const part of session.stream('package',location)) chunks.push(part);
      const record=packageEvidence(sm,entry,Buffer.concat(chunks),expected);
      await reject('Smelter release',session.run('head',{channel:'release-candidate'}));
      await reject('Smelter runs',session.run('runs',{limit:1,offset:0}));
      await reject('Smelter publish',session.run('publish',{channel:'qa',attempt:entry.attempt,
        run:entry.run,sha256:entry.sha256,expected_id:entry.event,confirm:true,request_id:randomUUID()}));
      const foreign=sm.select("SELECT attempt_id FROM runs JOIN pipelines USING(pipeline_id) WHERE project='other'")[0];
      await reject('Smelter foreign attempt',session.run('package',{...location,attempt:foreign.attempt_id,offset:0}));
      const result=await publishSummary({root,api:reports,f:sh,record,entry,summary,subject:artists.a.id});
      denied.push('Shnir publish by ingest actor','Shnir mismatched report digest');
      await reject('Shnir foreign summary',summary.run('summary',{project:'north'}));
      await reject('Shnir dump',summary.run('dump',{event:sh.files.event,file:'private-dump'}));
      await reject('Shnir attachment',summary.run('attachment',{event:sh.files.event,file:'private-log'}));
      await reject('Shnir raw link',summary.open('/api/v1/projects/tide/events/'+sh.files.event+'/attachments/private-dump'));
      assert.ok(same(await summary.run('search',{q:sh.northEvent.marker}),{items:[]}));
      denied.push('Shnir other project search');

      let recovery,denyRepeated;
      async function exclude(){
        const before=performance.now();
        await taskSite.exclude();
        return Math.ceil(performance.now()-before);
      }
      const external=[];
      async function deniedProducts(){
        if(process.env.PSINA_M22==='native')assert.equal(external.length,4);
        for(const [site,login] of external)assert.equal(await site.check(login.accessToken),false);
        const matrix=await access(ctx.owner,'matrix',{project,subject:artists.a.id});
        assert.equal(matrix.rights.length,0);
        await reject('revoked task',taskRead());
        await reject('revoked revision',read(),null);
        await reject('revoked package',session.run('package',{...location,offset:0}));
        await reject('revoked summary',summary.run('summary'));
        if(process.env.PSINA_M22==='native')await denyRepeated();
        for(const [site,identity] of clients) {
          assert.equal(await site.check(identity.accessToken),false);
          assert.equal(site.client.state().assignments.length,0);
        }
      }
      async function resync(){
        for(const [site] of clients){
          const previous=site.client.state();
          site.stopAdapter();
          const next=await site.startAdapter();
          assert.ok(!next.pendingAck && !next.reconcile && !next.assignments.length &&
            next.generation>previous.generation && next.sequence>previous.sequence);
        }
        for(const [site,login] of [...clients,...external])
          await assert.rejects(site.rp.userinfo(login.accessToken));
        await deniedProducts();
        const copies=await recovery.verify();
        await deniedProducts();
        return {resynchronized:clients.length,oldTokensRejected:clients.length+external.length,
          oldReadsDenied:4,repeatedReadsDenied:4,remainingRights:0,retainedStores:true,copies};
      }
      let syncMs;
      if(process.env.PSINA_M22==='native'){
        const {journey}=await import('../tests/pilot/journey.mjs');
        async function repeat(person){
          for(const [site,original] of clients){
            const login=await site.login(person);
            assert.ok(login.claims.azp===site.clientId && login.claims.iss===ctx.lab.base &&
              login.claims.sub===artists.a.id && login.claims.sid!==original.claims.sid);
            external.push([site,login]);
          }
          const [[,tasks],[,revisions],[,builds],[,reportsLogin]]=external;
          // Reopening an exclusive adapter invalidates its bound sessions.
          // Open the second set of product sessions after the backups so the
          // exclusion is exercised with working sessions on all four sites.
          const previousSummary=await summary.run('summary');
          const {captureStores}=await import('../tests/pilot/stores.mjs');
          recovery=await captureStores({base:db.root,identities:external,
            store,server,sm,root,entry,source,result,record});
          const newTasks=await pt.signIn(taskSite,tasks);
          assert.deepEqual(await newTasks.run('task.get',{task_id:f.task.id}),card);
          const newReader=await adapter.signIn(sourceSite,revisions);
          assert.equal((await reader.read(newReader.token,'rev2',target)).prefix_base64,seen.prefix_base64);
          const newBuild=await build.signIn(buildSite,builds);
          assert.equal((await newBuild.run('head',{channel:'qa'})).sha256,entry.sha256);
          const parts=[];
          for await(const part of newBuild.stream('package',location)) parts.push(part);
          assert.equal(hash(Buffer.concat(parts)),entry.sha256);
          const newReport=await errors.signIn(reportSite,reportsLogin);
          assert.deepEqual(await newReport.run('summary'),previousSummary);
          denyRepeated=async()=>{
            await reject('revoked external task',newTasks.run('task.get',{task_id:f.task.id}));
            await reject('revoked external revision',reader.read(newReader.token,'rev2',target),null);
            await reject('revoked external package',newBuild.run('package',{...location,offset:0}));
            await reject('revoked external summary',newReport.run('summary'));
          };
        }
        try{
          const run=await journey(ctx,{exclude,denied:deniedProducts,resync,repeat});
          syncMs=run.syncMs;
        }finally{recovery?.close();}
      }else{
        syncMs=await exclude();
        await deniedProducts();
      }
      assert.ok(syncMs<=10000,'Project withdrawal exceeded 10 seconds');
      assert.equal(await fixture.check(),fixture.history);
      sm.checkHistory();
      assert.equal(history(root,sh.limit),sh.before);
      assert.equal(await store.checkNorth(),manifest.north.snapshot);
      assert.equal(await store.checkControl(),manifest.control.snapshot);
      const versions={
        potaskuha:{version:'1.0.0-rc.3',base:'1722ef2a9f364280ceec6e40b30970c8818248b3',
          tree:'6a339467a290911f501bf043ccd26e9c640393ad',sha256:api.sha256,
          old:manifest.control.sha256,patch:fileHash('adapters/potask/store.patch')},
        lode:{version:process.env.LODE_BUILD_VERSION,base:'4beae06d2e43b2ebb720d4470fdaa0d449f22c64',
          tree:'740450a44f384478424ce4ad87475101508f4b8a',sha256:fileHash(bin('loded')),
          cli:fileHash(bin('lode')),patch:fileHash('adapters/lode/core.patch')},
        smelter:{version:'1.2.2',base:'5732bbbcee61186d7b856f95466e7db84c2f7585',
          tree:'e86512e82d12fab744220dcfb9a205fd54f79ca6',sha256:sm.sha256,patch:fileHash('adapters/smelter/server.patch')},
        shnir:{version:'1.0.0-rc.1',base:'cdb3ba18bc77a2ae24522a9b2268b4616ff817ed',
          tree:'f8fe56591d64d9cbd1ab1f1ef05c58d0485dc898',sha256:reports.sha256,
          old:sh.legacy,patch:fileHash('adapters/shnir/store.patch')}
      };
      return {versions,subject:artists.a.id,links,project,assignments:[first,second],
        chain:{task:{...fixture.source,author:fixture.author},revision:source,
          build:{...location,pipeline:record.pipeline_id,worker:record.agent_id,assignedBy:record.actor,
            result:record.result,package:record.package},summary:result},
        checks:{oneSession:true,crossClientDenials:crossClient.length,crossClient,denied,syncMs,remainingRights:0,
          privateDataDisclosed:false,control:manifest.control.snapshot,north:manifest.north.snapshot,
          shnirHistory:sh.before,smelterHistory:sm.baseline}};
    });
  } finally {await host.close();}
}

const evidence=await withProduct(async ctx=>{
  const server=await lodeServer(ctx.db,'a');
  try {
    let result;
    await withTasks(ctx.db,async store=>{result=await lineage(ctx,server,store);});
    assert.ok(result?.chain);
    return result;
  } finally {await server.close();}
},{pilot:process.env.PSINA_M22==='native'});
assert.equal(fileHash('target/debug/psina'+exe),psinaSha256);
const report={T165:true,commit:GITHUB_SHA,os:ECOSYSTEM_OS,platform:process.platform,
  candidate:ECOSYSTEM_CANDIDATE,psinaSha256,fixtures,...evidence};
writeFileSync(join(RUNNER_TEMP,'ecosystem.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({T165:true,commit:GITHUB_SHA,os:ECOSYSTEM_OS,psinaSha256,
  products:Object.keys(report.versions),negativeChecks:denied.length}));
