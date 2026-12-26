// A12: two independent stores. Only Tide on the upgraded instance joins PSina.
import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {assertPreserved} from '../tests/migration-fixtures/baseline.mjs';
import {database,directory,embed,projection,seed as seedTasks,snapshot} from './potask-store.mjs';

const read=root=>(sql,...params)=>database(root,db=>db.prepare(sql).get(...params));
const cutoff=root=>read(root)('SELECT max(seq) n FROM audit').n;
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const ids=f=>({project:f.project,team:f.team,owner:f.owner,agent:f.agent,task:f.task.id});

async function north(api,f,root) {
  const local=api.local;
  const {id:project}=await local(f.token,'project.create',{name:'North',key:'NORTH'});
  const {id:team}=await local(f.token,'team.create',{project_id:project,name:'Private'});
  const username='North lead',password=randomBytes(24).toString('hex');
  const invitation=await local(f.token,'member.add',{project_id:project,team_id:team,username,role:'owner'});
  const {user_id:owner,token}=await local('','auth.activate',{username,password,code:invitation.code});
  assert.equal(owner,invitation.user_id);
  assert.notEqual(owner,f.owner);
  const act=(op,fields)=>local(token,op,{project_id:project,...fields});
  assert.ok((await act('member.revoke',{user_id:f.owner})).ok);
  const title='NorthernCobalt';
  const task=await act('task.create',{title,team_id:team,assignee_id:owner,description:'Private North task'});
  const query={project_id:project,task_id:task.id};
  await assert.rejects(local(f.token,'task.get',query),{code:'not_found'});

  // Include all North audit events, even those written after the pilot starts.
  // Local login events belong to the account and carry no project ID.
  const signature=()=>database(root,db=>digest([
    db.prepare('SELECT * FROM projects WHERE id=?').get(project),
    ...['members','teams','tasks','assignments','proposals','comments','attachments','audit']
      .map(table=>db.prepare('SELECT * FROM '+table+' WHERE project=? ORDER BY rowid').all(project))
  ]));
  const baseline=signature();
  async function checkNorth(artist) {
    // The existing login must survive mode changes affecting only the Tide pilot.
    const members=await act('member.list');
    assert.deepEqual(members.items.map(r=>[r.user_id,r.role,r.team_id]),[[owner,'owner',team]]);
    assert.equal((await act('task.get',{task_id:task.id})).id,task.id);
    const fresh=await local('','auth.login',{username,password});
    assert.equal(fresh.user_id,owner);
    assert.equal((await local(fresh.token,'task.get',query)).assignee_id,owner);
    if(artist) {
      // A broken session must not make the isolation probes pass.
      assert.equal((await artist.run('task.get',{task_id:f.task.id})).id,f.task.id);
      for(const task_id of [task.id,task.key]) {
        await assert.rejects(artist.run('task.get',{task_id}),{code:'not_found'});
        await assert.rejects(artist.run('task.transition',{task_id,status:'in_progress',
          expected_revision:task.revision,idempotency_key:randomUUID()}),{code:'not_found'});
      }
      await assert.rejects(artist.run('task.list',{project_id:project}),{code:'denied'});
      for(const suggest of [false,true])
        assert.equal((await artist.run('task.search',{q:title,suggest})).count,0);
    }
    assert.equal(signature(),baseline);
    return baseline;
  }
  return {checkNorth,manifest:{project,owner,team,task:task.id,snapshot:baseline}};
}

// Model only the three lease transitions in the pilot. Preserve every column
// of the other assignments, all previous proposals and the entire old audit.
function afterInvestigation(before,current,f) {
  const expected=structuredClone(before);
  const assignment=id=>expected.rows.assignments.find(a=>a.id===id);
  const old=assignment(f.running);
  assert.equal(old.status,'running');
  Object.assign(old,{agent:null,status:'queued',lease_until:null});
  const first=assignment(f.jobs[0]),second=assignment(f.jobs[1]);
  assert.ok(first.status==='queued' && second.status==='queued');
  const additions=current.rows.proposals.filter(p=>p.assignment===first.id);
  assert.equal(additions.length,1);
  const [proposal]=additions;
  assert.ok(proposal.project===f.project && proposal.task===f.task.id && proposal.agent===f.agent &&
    proposal.expected_revision===f.task.revision && !proposal.superseded &&
    proposal.decision===null && proposal.decided_by===null && proposal.comment===null);
  expected.rows.proposals.push(proposal);
  Object.assign(first,{agent:f.agent,status:'submitted',generation:first.generation+1,result:proposal.hypothesis});
  second.generation++;
  return expected;
}

export async function withTasks(db,test) {
  const controlRoot=directory(db.root);
  const control=await seedTasks(controlRoot);
  control.auditEnd=cutoff(controlRoot);
  const controlSnapshot=snapshot(controlRoot,control);
  const original=projection(controlRoot,control,'potask-control');
  return embed(controlRoot,true,async ctrl=>{
    async function checkControl() {
      assert.equal((await ctrl.local('','version')).schema,6);
      const {username,password}=control;
      const {user_id,token}=await ctrl.local('','auth.login',{username,password});
      assert.equal(user_id,control.owner);
      const task=await ctrl.local(token,'task.get',{project_id:control.project,task_id:control.task.id});
      assert.equal(task.id,control.task.id);
      assert.equal(task.assignee_id,control.owner);
      assertPreserved(original,projection(controlRoot,control,'potask-control'));
      assert.equal(snapshot(controlRoot,control),controlSnapshot);
      return controlSnapshot;
    }
    await checkControl();
    const root=directory(db.root);
    const f=await seedTasks(root);
    assert.notEqual(f.owner,control.owner);
    f.auditEnd=cutoff(root);
    const legacy=projection(root,f);
    const row=read(root);
    const job=id=>row('SELECT status,agent,generation,lease_until FROM assignments WHERE id=?',id);
    return embed(root,false,async api=>{
      assert.equal((await api.local('','version')).schema,7);
      assertPreserved(legacy,projection(root,f));
      const {checkNorth,manifest:northInfo}=await north(api,f,root);
      await checkNorth();
      f.auditEnd=cutoff(root);
      const baseline=projection(root,f);
      const before=snapshot(root,f);
      function checkSnapshot({workflow=false}={}) {
        const current=projection(root,f);
        assertPreserved(workflow?afterInvestigation(baseline,current,f):baseline,current);
        assert.equal(snapshot(root,f),before);
        return before;
      }
      const login=async()=> (await api.local('','auth.login',{username:f.username,password:f.password})).token;
      const manifest={installation:'potask-sq',schema:7,sha256:api.sha256,...ids(f),snapshot:before,
        north:northInfo,control:{installation:'potask-control',schema:6,sha256:ctrl.sha256,
          ...ids(control),snapshot:controlSnapshot}};
      const result=await test({api,f,login,job,row,checkControl,checkNorth,checkSnapshot,manifest});
      await checkNorth();
      await checkControl();
      return result;
    });
  });
}
