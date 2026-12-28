import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {bridge} from '../adapters/potask/bridge.mjs';
import {worker,parameters} from '../adapters/potask/lease.mjs';
import {withProduct} from './product-lab.mjs';
import {database,directory,embed,projection,seed,snapshot} from './potask-store.mjs';
import {assertPreserved} from '../tests/migration-fixtures/baseline.mjs';

await withProduct(async ({artists,db,connect,lab})=>{
  const root=directory(db.root);
  const f=await seed(root);
  const {project,owner,token,username,password,first,second,invited,task,other,move,agent,agentToken}=f;
  const row=(sql,...args)=>database(root,c=>c.prepare(sql).get(...args));
  f.auditEnd=row('SELECT max(seq) n FROM audit').n;
  const before=snapshot(root,f);
  const baseline=projection(root,f);
  const job=id=>row('SELECT status,agent,generation,lease_until FROM assignments WHERE id=?',id);
  const running=job(f.running);
  assert.equal(running.status,'running');
  await embed(root,false,async api=>{
    const {bridge:call,local}=api;
    assert.equal((await local('','version')).schema,7);
    assertPreserved(baseline,projection(root,f));
    assert.equal(snapshot(root,f),before);
    assert.deepEqual(job(f.running),running);
    const installation='potask-sq', team_id=f.team;
    let duringRead;
    const adapter=bridge({installation,team_id,async call(op,input){
      const value=await call(op,input);
      if(op==='task.list' && duringRead){
        const pause=duringRead;
        duringRead=undefined;
        await pause();
      }
      return value;
    }});
    const login=async()=> (await local('','auth.login',{username,password})).token;
    const act=(t,op,v={})=>local(t,op,{project_id:project,...v});
    const who=t=>act(t,'whoami');
    assert.equal((await who(token)).user_id,owner);
    await assert.rejects(adapter.identify(token),{code:'unauthenticated'});
    await assert.rejects(adapter.identify(first.code),{code:'unauthenticated'});
    await assert.rejects(adapter.identify(agentToken),{code:'unauthenticated'});
    const team={object_type:'team',object_id:team_id,operation:'team.tasks'};
    const propose={object_type:'task',object_id:task.id,operation:'task.propose'};
    const site=await connect({kind:'potaskuha',installation,local_id:owner,local_project:project,
      targets:[team,propose],adapter,prove:async()=>adapter.identify(await login()),
      additional:[{name:'b',local_id:second.user_id,prove:()=>adapter.identify(second.code)}],
      inventory:{authorship:[owner,agent]}});
    assertPreserved(baseline,projection(root,f));
    const active=()=>row('SELECT id,active,password_hash IS NULL AS passwordless FROM users WHERE id=?',second.user_id);
    assert.deepEqual({...active()},{id:second.user_id,active:1,passwordless:1});
    await assert.rejects(adapter.identify(second.code),{code:'unauthenticated'});
    await assert.rejects(local('','auth.activate',{username:invited.username,password,code:second.code}));
    await assert.rejects(call('link',{installation,local_id:owner,subject:artists.b.id,token:await login()}));
    const retry=await act(token,'member.add',invited);
    assert.ok(retry.user_id===second.user_id && !retry.code);
    await act(token,'member.revoke',{user_id:second.user_id});
    assert.equal(active().active,1);
    const returned=await act(token,'member.add',invited);
    assert.ok(returned.user_id===second.user_id && !returned.code);
    await assert.rejects(act(token,'member.revoke',{user_id:owner}),{code:'last_owner'});
    await assert.rejects(act(token,'member.add',{username,role:'viewer',team_id}),{code:'last_owner'});
    assertPreserved(baseline,projection(root,f));
    assert.equal(snapshot(root,f),before);
    await site.setMode('pilot');
    await assert.rejects(who(token),{code:'unauthenticated'});
    await assert.rejects(who(agentToken),{code:'unauthenticated'});
    assert.equal(job(f.running).status,'queued');
    await site.setMode('managed');
    await assert.rejects(login());
    const primary=await site.login(), secondary=await site.login(artists.b);
    await assert.rejects(adapter.signIn(site,primary));
    await site.grant();
    await site.grant(team,artists.b);
    for(const delta of [{azp:'other'},{iss:'https://other.invalid'},{sid:''}]){
      await assert.rejects(adapter.signIn(site,{...primary,claims:{...primary.claims,...delta}}),{code:'denied'});
    }
    const author=await adapter.signIn(site,primary);
    const artist=await adapter.signIn(site,secondary);
    console.log(JSON.stringify({T112:'POTaskUHA',sha256:api.sha256,schema:7,author:owner,
      activated:second.user_id,links:[...site.links.values()].map(l=>l.link_id),passwordless:true,
      survivedCleanup:true,lastOwnerProtected:true,legacyDenied:true,migrated:before}));

    await tasks({artist,author,f});
    await work({site,propose,f,call,author,job,row});
    const idle=await adapter.signIn(site,primary);
    duringRead=()=>site.revoke(team,{offline:true});
    await assert.rejects(author.run('task.list'),{code:'denied'});
    assert.equal(duringRead,undefined);
    await site.sync();
    await site.grant(team);
    for(const old of [author,idle])await assert.rejects(old.run('task.list'),{code:'denied'});
    const fresh=await adapter.signIn(site,await site.login());
    assert.equal((await fresh.run('task.list')).count,2);
    fresh.logout();
    await assert.rejects(fresh.run('task.list'),{code:'denied'});
    assert.equal((await artist.run('task.get',{task_id:task.id})).id,task.id);
    if(process.env.PSINA_MAINTENANCE==='1'){
      await (await import('./maintenance.mjs')).exerciseMaintenance({lab,site});
    }
    await site.setMode('standalone');
    await assert.rejects(artist.run('task.list'));
    await assert.rejects(who(token));
    await assert.rejects(who(agentToken));
    const recovered=await login();
    assert.equal((await who(recovered)).user_id,owner);
    await assert.rejects(act(recovered,'member.revoke',{user_id:owner}),{code:'last_owner'});
    const board=row('SELECT board_revision FROM projects WHERE id=?',project);
    assert.equal(board.board_revision,baseline.rows.projects[0].board_revision+1);
    const moved=row('SELECT status,revision FROM tasks WHERE id=?',move.id);
    assert.deepEqual({...moved},{status:'in_progress',revision:move.revision+1});
    const after=snapshot(root,f);
    assert.equal(after,before);
    assert.equal(active().passwordless,1);
    assert.equal(active().active,1);
    console.log(JSON.stringify({A11:installation,before,after,rollback:true,
      originalLease:running.generation,released:job(f.running).status,
      activationPreserved:true,oldSessionsDenied:true,localOwnerLogin:true,
      deniedDuringRead:true,activeAndIdleDenied:true,newSessionAllowed:true,wrongClientDenied:true}));
  });
});

async function tasks({artist,author,f}) {
  const {task,other,move,team}=f;
  const run=artist.run;
  const list=await run('task.list');
  assert.equal(list.count,2);
  assert.deepEqual(list.items.map(t=>t.id).sort(),[move.id,task.id].sort());
  assert.equal((await run('task.get',{task_id:task.key})).assignee_id,f.owner);
  for(const suggest of [false,true]) {
    assert.equal((await run('task.search',{q:'cedar',suggest})).count,0);
    assert.equal((await run('task.search',{q:'Rock',suggest})).items[0].id,task.id);
  }
  for(const task_id of [other.id,other.key]) {
    await assert.rejects(run('task.get',{task_id}),{code:'not_found'});
    await assert.rejects(run('task.transition',{task_id,status:'in_progress',
      expected_revision:1,idempotency_key:randomUUID()}),{code:'not_found'});
  }
  const file=await run('attachment.get',{task_id:task.id,attachment_id:f.file.id});
  assert.equal(Buffer.from(file.content_base64,'base64').toString(),'granite');
  for(const task_id of [task.id,other.id]) {
    await assert.rejects(run('attachment.get',{task_id,attachment_id:f.hidden.id}),{code:'not_found'});
  }
  await assert.rejects(run('task.list',{team_id:f.qa}),{code:'denied'});
  await assert.rejects(run('task.list',{project_id:'other'}),{code:'denied'});
  await assert.rejects(author.run('task.get',{task_id:other.id}),{code:'not_found'});
  const change={task_id:move.id,status:'in_progress',expected_revision:move.revision,idempotency_key:randomUUID()};
  const changed=await run('task.transition',change);
  assert.equal(changed.status,'in_progress');
  assert.deepEqual(await run('task.transition',change),changed);
  assert.equal((await author.run('task.get',{task_id:move.id})).revision,move.revision+1);
  console.log(JSON.stringify({T113:team,visible:list.count,transition:changed.id,
    denied:['other team','direct link','attachment','search','suggest','transition','other project']}));
}

async function work({site,propose,f,call,author,job,row}) {
  const task_id=f.task.id, team_id=f.team;
  const count=id=>row('SELECT count(*) n FROM proposals WHERE assignment=?',id).n;
  const cases=[];
  for(const [index,assignment_id] of f.jobs.entries()) {
    const proposal={assignment_id,revision:f.task.revision,body:'Review the highlights',hypothesis:'Check brightness'};
    const signer=await site.agent(propose,parameters(proposal));
    const request_id=randomUUID();
    const proof=signer.proof(request_id),continuation=signer.proof(request_id,'continue');
    let active=false,submission,attempts=0;
    const w=worker({site,team_id,task_id,agent:f.agent,executor_id:signer.executor_id,
      async call(op,input) {
        const result=await call(op,input);
        if(op==='task.propose') {
          submission=input;
          throw Error('Simulate lost local response after commit');
        }
        return result;
      },
      async send(body) {
        const r=await site.send(body);
        if(body.action==='machine-result' && body.outcome==='completed' && ++attempts===1)
          throw Error('Simulate lost PSina acknowledgment');
        return r;
      }
    });
    const input={proof,continuation,proposal,async prepare(lease) {
      active=true;
      assert.equal(job(assignment_id).status,'running');
      assert.equal(job(assignment_id).generation,lease.lease_generation);
      if(index===0) await signer.revoke();
      if(index===1) await new Promise(resolve=>setTimeout(resolve,5100));
    }};
    await assert.rejects(w.run({...input,proposal:{...proposal,body:'replacement'}}),{code:'denied'});
    if(index<2) {
      await assert.rejects(w.run(input),{code:'denied'});
      assert.ok(active);
      assert.equal(count(assignment_id),0);
      assert.equal(job(assignment_id).status,'queued');
      const state=await signer.status();
      assert.equal(state.decisions[0].outcome,'cancelled');
      if(!index) assert.ok(state.revoked && state.generation>signer.grant.generation);
      await assert.rejects(w.run(input));
      cases.push({reason:index?'expired':'revoked',generation:signer.grant.generation,
        decision:state.decisions[0].decision_id,proposals:0});
      continue;
    }
    const result=await w.run(input);
    assert.ok(active && submission && result.status==='pending');
    assert.equal(attempts,2);
    assert.equal(count(assignment_id),1);
    const state=await signer.status();
    assert.equal(state.decisions[0].outcome,'completed');
    assert.equal(state.decisions[0].receipt_id,result.proposal_id);
    await assert.rejects(w.run(input));
    const repeat={...submission,expires_at_ms:Date.now()+4900};
    assert.deepEqual(await call('task.propose',repeat),result);
    await assert.rejects(call('task.propose',{...repeat,body:'replacement'}));
    const decision={task_id,proposal_id:result.proposal_id,decision:'accept'};
    await assert.rejects(call('proposal.decide',{...repeat,...decision}),{code:'forbidden'});
    assert.equal(row('SELECT decision FROM proposals WHERE id=?',result.proposal_id).decision,null);
    const accepted=await author.run('proposal.decide',decision);
    assert.ok(accepted.status==='accepted' && accepted.comment_id);
    assert.deepEqual(await author.run('proposal.decide',decision),accepted);
    const record=row('SELECT agent,decided_by,comment FROM proposals WHERE id=?',result.proposal_id);
    assert.equal(record.agent,f.agent);
    assert.equal(record.decided_by,f.owner);
    assert.equal(record.comment,accepted.comment_id);
    assert.equal(count(assignment_id),1);
    const body='assistant · ИИ\n'+proposal.body;
    assert.equal(row('SELECT count(*) n FROM comments WHERE task=? AND body=?',task_id,body).n,1);
    assert.equal(row('SELECT author FROM comments WHERE id=? AND body=?',record.comment,body).author,f.owner);
    cases.push({decision:submission.decision_id,generation:submission.generation,
      lease:result.lease_generation,proposal:result.proposal_id,proposals:1,
      human:record.decided_by,agent:record.agent,comment:record.comment});
  }
  console.log(JSON.stringify({T114:task_id,cases}));
}
