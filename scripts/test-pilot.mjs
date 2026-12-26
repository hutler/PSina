// M12 isolated cohort on real product stores. No production data or external identity services.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {bridge} from '../adapters/potask/bridge.mjs';
import {access} from './access-lab.mjs';
import {seed,target} from './lode-depot.mjs';
import {bin,lodeServer,spare} from './lode-server.mjs';
import {withProduct} from './product-lab.mjs';
import {identity} from './pilot-identity.mjs';
import {investigate} from './pilot-agent.mjs';
import {withTasks} from './pilot-tasks.mjs';

const hash=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
const exe=process.platform==='win32'?'.exe':'';
const stamps=site=>{
  const {sequence,generation,mode}=site.client.state();
  return {sequence,generation,mode};
};
async function denied(probe,expected) {
  const started=performance.now();
  await assert.rejects(probe,expected);
  const elapsed=Math.ceil(performance.now()-started);
  assert.ok(elapsed<=5000,'Access check exceeded five seconds');
  return elapsed;
}

async function prepare({db,owner,artists},server) {
  const change=async(call,...args)=>{
    const {rows}=await db.app.query('SELECT psina.'+call+' AS ok',args);
    assert.equal(rows[0].ok,true,call);
  };
  await change("create_project($1,'north','North')",owner.id);
  await change("create_team($1,'tide','env','Environment')",owner.id);
  await change("create_team($1,'north','polar','Polar')",owner.id);
  await change("change_project_owner($1,'north',$2,'transfer',1)",owner.id,artists.b.id);
  const {api,admin}=server;
  assert.ok([200,201].includes((await api('/depots',{token:admin,body:{name:'north'}})).status));
  const north=()=>api('/depots/north/branches',{token:admin});
  const baseline=await north();
  assert.equal(baseline.status,200);
  const compare=await seed(server);
  const snapshot=await compare(1);
  async function isolation(online=true) {
    assert.deepEqual(await north(),baseline);
    if(online) {
      const matrix=await access(artists.b,'matrix',{project:'north',subject:artists.a.id});
      assert.equal(matrix.rights.length,0);
      assert.equal(matrix.requests.length,0);
    }
    const observed=await compare(1);
    assert.deepEqual(observed,snapshot);
    return observed.after;
  }
  await isolation();
  return {snapshot,isolation};
}

async function pilot(ctx,server,{snapshot,isolation},store) {
  const {db,lab,owner,product,artists,project,connect}=ctx;
  const artist=artists.a,subject=artist.id;
  const {api,f,login,job,row,checkControl,checkNorth,checkSnapshot,manifest}=store;
  const {installation,local_id,prove,adapter}=server;
  const pt=bridge({installation:'potask-sq',call:api.bridge,team_id:f.team});
  const versions={revision:process.env.GITHUB_SHA,os:process.platform,node:process.version,
    psina:hash('target/debug/psina'+exe),
    lode:{base:'4beae06d2e43b2ebb720d4470fdaa0d449f22c64',core:'740450a44f384478424ce4ad87475101508f4b8a',
      installation,local_id,server:hash(bin('loded')),cli:hash(bin('lode')),snapshot:snapshot.before},
    potask:{base:'1722ef2a9f364280ceec6e40b30970c8818248b3',tree:'6a339467a290911f501bf043ccd26e9c640393ad',
      installation:'potask-sq',...manifest}};
  console.log(JSON.stringify({T121:versions}));
  const lode=await connect({installation,local_id,prove,adapter,local_project:'game',
    redirectUri:'https://127.0.0.1:'+await spare()+'/callback',targets:[
      {object_type:'path',object_id:'assets',operation:'path.read'},
      {object_type:'revision',object_id:'rev2',operation:'revision.read'}]});
  lode.loginTarget=lode.targets[0];
  server.site=lode;
  const potask=await connect({peerName:'b',kind:'potaskuha',installation:'potask-sq',
    local_id:f.owner,local_project:f.project,adapter:pt,prove:async()=>pt.identify(await login()),
    inventory:{authorship:[f.owner,f.agent]},targets:[
      {object_type:'team',object_id:f.team,operation:'team.tasks'},
      {object_type:'task',object_id:f.task.id,operation:'task.propose'}]});
  const checks=async(online=true,user)=>{
    return {control:await checkControl(),north:await checkNorth(user),lode:await isolation(online)};
  };
  const linked={...await checks(),potask:checkSnapshot()};
  await lode.setMode('pilot');
  await potask.setMode('pilot');
  await assert.rejects(server.login());
  await assert.rejects(login());
  const matrix=()=>access(owner,'matrix',{project,subject});
  const rules=(site,product)=>site.targets.map(t=>({...t,product,installation_id:site.installation,days:2}));
  const profile='artist3d';
  const {version}=await access(owner,'publish',{project,profile,expected:0,
    rules:[...rules(lode,'lode'),...rules(potask,'potaskuha')]});
  const batches=[];
  async function grant() {
    const expires=new Date(Date.now()+(batches.length?86400000:60000)).toISOString();
    const batch=await access(owner,'draft',{project,profile,version,subject,teams:['env'],expires});
    assert.equal(batch.requests.length,2);
    for(let request of batch.requests) {
      for(const [actor,action] of [[owner,'submit'],[owner,'lead'],[product,'owner']]) {
        request=await access(actor,action,{id:request.id,expected:request.version});
      }
    }
    await lode.sync();
    await potask.sync();
    const {rights}=await matrix();
    assert.equal(rights.length,4);
    for(const request of batch.requests) assert.equal(rights.filter(r=>r.request_id===request.id).length,2);
    batches.push({id:batch.batch_id,requests:batch.requests.map(r=>r.id),expires});
  }
  const task=user=>user.run('task.get',{task_id:f.task.id});
  const read=session=>adapter.read(session.token,lode.targets[1],target);
  async function verify(who,allowed) {
    const first=await lode.login(who),second=await potask.login(who);
    assert.ok(first.subject===subject && second.subject===subject);
    if(!allowed) {
      await assert.rejects(adapter.signIn(lode,first));
      await assert.rejects(pt.signIn(potask,second));
      return;
    }
    const session=await adapter.signIn(lode,first),user=await pt.signIn(potask,second);
    assert.equal((await adapter.whoami(session.token)).principal.name,server.userName);
    assert.equal((await read(session)).revision,2);
    assert.equal((await task(user)).assignee_id,f.owner);
    await assert.rejects(user.run('task.get',{task_id:f.other.id}),{code:'not_found'});
    const foreign=await server.api('/depots/north/branches',{token:session.token});
    assert.ok([401,403,404].includes(foreign.status));
    await checks(true,user);
    return {session,user};
  }
  await grant();
  const employment=await identity({lab,owner,artists,product,lode,potask,verify,grant});
  const revokeTask=async()=>{
    const request=(await matrix()).requests.find(r=>r.installation_id===potask.installation && r.status==='confirmed');
    assert.ok(request);
    await access(owner,'revoke',{id:request.id,expected:request.version});
    return request.id;
  };
  const {evidence:agent,retryRevoked}=await investigate({lab,artist,lode,potask,server,f,call:api.bridge,job,row,
    withdraw:revokeTask,restore:async()=>{await potask.sync();await potask.grant();}});
  const before=await verify(artist,true);
  await lab.shutdown();
  const outage=await Promise.all([denied(()=>read(before.session)),denied(()=>task(before.user))]);
  await checks(false);
  await lab.restart();
  await lode.sync();
  await potask.sync();
  const current=await verify(artist,true);
  const idle=await pt.signIn(potask,await potask.login());
  const prior=stamps(potask);
  potask.stopAdapter();
  const adapterMs=await denied(()=>task(current.user),{code:'denied'});
  await assert.rejects(potask.sync());
  assert.equal((await read(current.session)).revision,2);
  const revoked=[];
  const started=performance.now();
  while((await matrix()).rights.some(r=>r.installation_id===potask.installation)) {
    assert.ok(revoked.length<2);
    revoked.push(await revokeTask());
  }
  const restored=await potask.startAdapter();
  const recoveryMs=Math.ceil(performance.now()-started);
  assert.ok(restored.sequence>prior.sequence && restored.generation>prior.generation);
  assert.equal(restored.assignments.length,0);
  await assert.rejects(task(current.user));
  await assert.rejects(pt.signIn(potask,await potask.login()));
  assert.equal((await read(current.session)).revision,2);
  const recovered=stamps(potask);
  await potask.setMode('standalone');
  await assert.rejects(task(current.user),{code:'denied'});
  await assert.rejects(task(idle),{code:'denied'});
  await retryRevoked();
  const who=token=>api.local(token,'whoami',{project_id:f.project});
  await assert.rejects(who(f.token));
  assert.equal((await who(await login())).user_id,f.owner);
  assert.equal(stamps(lode).mode,'pilot');
  assert.equal((await read(current.session)).revision,2);
  const after={...await checks(),potask:checkSnapshot({workflow:true})};
  assert.deepEqual(after,linked);
  const rollback={outageMs:{lode:outage[0],potask:outage[1]},adapterMs,recoveryMs,revoked,prior,recovered,
    final:stamps(potask),lode:stamps(lode),legacyDenied:true,emergencyLogin:true,linked,after,
    revokedAgentDenied:true,idleSessionDenied:true,
    unchanged:['lodeHistory','potaskHistory','control','north']};
  console.log(JSON.stringify({T124:rollback}));
  return {versions,subject,links:[lode.link_id,potask.link_id],batches,employment,agent,rollback};
}

const evidence=await withProduct(async ctx=>{
  const server=await lodeServer(ctx.db,'a');
  try {
    const depot=await prepare(ctx,server);
    let result;
    await withTasks(ctx.db,async store=>{result=await pilot(ctx,server,depot,store);});
    assert.ok(result?.rollback);
    return result;
  } finally {await server.close();}
},{pilot:true});
assert.ok(evidence?.agent && evidence?.employment);
if(process.env.RUNNER_TEMP)writeFileSync(join(process.env.RUNNER_TEMP,'pilot.json'),
  JSON.stringify(evidence,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({A12:'passed',revision:process.env.GITHUB_SHA}));
