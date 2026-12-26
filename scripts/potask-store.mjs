// Test-only subprocess. The legacy and current Rust embeddings never listen
// on a network port. No credentials in argv, stdout reports or logs.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync,mkdtempSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {DatabaseSync} from 'node:sqlite';

const hash=data=>createHash('sha256').update(data).digest('hex');
export const directory=parent=>mkdtempSync(join(parent,'potask-'));
export function database(root,fn) {
  const db=new DatabaseSync(join(root,'potask.db'),{readOnly:true});
  try {return fn(db);} finally {db.close();}
}

export async function embed(root,legacy,fn) {
  const name=legacy?'legacy':'psina';
  const base=legacy?(process.env.POTASK_OLD||'target/potask-v6'):(process.env.POTASK_NEW||'target/potask');
  const exe=resolve(base,'target/debug/examples',name+(process.platform==='win32'?'.exe':''));
  const sha256=hash(readFileSync(exe));
  const child=spawn(exe,[root],{windowsHide:true,stdio:['pipe','pipe','inherit'],
    env:Object.fromEntries(Object.entries(process.env).filter(([k])=>/^(path|systemroot|windir|temp|tmp|tmpdir|home|userprofile)$/i.test(k)))});
  const stopped=once(child,'close');
  child.stdin.on('error',()=>{});
  const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  let end=Promise.resolve();
  function invoke(q) {
    const job=end.then(async()=>{
      child.stdin.write(JSON.stringify(q)+'\n');
      const line=await lines.next();
      if(line.done) throw Error('POTaskUHA process stopped');
      const {error,data}=JSON.parse(line.value);
      if(error) throw Object.assign(Error(q.op+' / '+error),{code:error});
      return data;
    });
    end=job.catch(()=>{});
    return job;
  }
  const api={
    init:code=>invoke({op:'init',code}),
    local:(token,op,input={})=>invoke({op,token,input:{idempotency_key:randomUUID(),request_id:randomUUID(),...input}}),
    bridge:(op,input)=>invoke({op,input,bridge:true}),
    sha256
  };
  try { return await fn(api); }
  finally {
    child.stdin.end();
    const [code]=await stopped;
    assert.equal(code,0,'POTaskUHA exit');
  }
}

// Use the original release's operations, including activation, agent session,
// running lease and independent pending proposal, before opening schema 7.
export async function seed(root) {
  return embed(root,true,async api=>{
    const code=randomUUID(), username='Tide lead', password=randomBytes(24).toString('hex');
    assert.equal((await api.init(code)).schema,6);
    const {user_id:owner,token}=await api.local('','auth.activate',{username,password,code});
    const {id:project}=await api.local(token,'project.create',{name:'Tide',key:'TIDE'});
    const call=(op,input={})=>api.local(token,op,{project_id:project,...input});
    const {id:team}=await call('team.create',{name:'Environment'});
    const {id:qa}=await call('team.create',{name:'QA'});
    await call('member.add',{username,role:'owner',team_id:team});
    const invited={username:'new artist',role:'member',team_id:team};
    const first=await call('member.add',invited);
    const second=await call('member.add',invited);
    assert.ok(first.user_id===second.user_id && first.code!==second.code);
    await call('member.add',{username:'Pending lead',role:'owner',team_id:qa});
    await assert.rejects(call('member.revoke',{user_id:owner}),{code:'last_owner'});
    const record=async (title,team_id)=>call('task.create',{title,team_id,assignee_id:owner,description:title+' brief'});
    const task=await record('Rock',team), other=await record('Hidden cedar',qa);
    const move=await record('Bridge',team);
    const attach=(task_id,text)=>call('attachment.add',{task_id,name:'notes.txt',content_base64:Buffer.from(text).toString('base64')});
    const file=await attach(task.id,'granite'), hidden=await attach(other.id,'private');
    await call('comment.add',{task_id:task.id,body:'Inspect the rock.'});
    const {agent_id:agent,token:agentToken}=await call('agent.create',{name:'assistant',
      scopes:['task.context','assignment.claim','assignment.submit','proposal.create','assignment.renew']});
    const job=async()=> (await call('assignment.create',{task_id:task.id,goal:'Review surface'})).id;
    const bot=(op,fields)=>api.local(agentToken,op,{project_id:project,...fields});
    const done=await job();
    const {generation}=await bot('assignment.claim',{assignment_id:done});
    await bot('assignment.submit',{assignment_id:done,generation,result:'observed'});
    const context=await bot('task.context',{task_id:task.id});
    const old=await bot('proposal.create',{task_id:task.id,assignment_id:done,
      expected_revision:task.revision,evidence_ids:[context.facts[0].id],hypothesis:'Check tone',
      missing:[],action:{kind:'comment.add',text:'Try another material'}});
    const running=await job();
    await bot('assignment.claim',{assignment_id:running});
    const jobs=[await job(),await job(),await job()];
    console.log(JSON.stringify({T111:'POTaskUHA',schema:6,sha256:api.sha256,author:owner,
      existingProposal:old.id,running,team,project,task:task.id}));
    return {project,team,qa,owner,token,username,password,first,second,invited,task,other,move,
      file,hidden,agent,agentToken,done,running,jobs};
  });
}

// Compare all business rows before any deliberate policy or workflow change.
// Include just the password presence flag, never credential material.
export function projection(root,f,installation='potask-sq') {
  return database(root,db=>{
    const rows={};
    for (const table of ['projects','teams','members','tasks','assignments','proposals','comments'])
      rows[table]=db.prepare('SELECT * FROM '+table).all();
    rows.users=db.prepare('SELECT id,username,admin,owner_id,password_hash IS NOT NULL AS has_password FROM users').all();
    rows.audit=db.prepare('SELECT * FROM audit WHERE seq<=?').all(f.auditEnd);
    return {format:1,product:'potask',installation:{id:installation,database:'sqlite'},rows};
  });
}

export function snapshot(root,f) {
  return database(root,db=>{
    const rows=(sql,...p)=>db.prepare(sql).all(...p);
    const state={
      users:rows('SELECT id,username,admin,owner_id,password_hash IS NOT NULL AS credential FROM users ORDER BY id'),
      members:rows('SELECT * FROM members ORDER BY project,user_id'),
      teams:rows('SELECT * FROM teams ORDER BY id'),
      projects:rows('SELECT id,key,name,revision,archived,next_num FROM projects ORDER BY id'),
      tasks:rows('SELECT id,project,key,number,kind,archived,parent,fields FROM tasks ORDER BY id'),
      revisions:rows('SELECT id,status,revision FROM tasks WHERE id<>? ORDER BY id',f.move.id),
      files:rows('SELECT * FROM attachments ORDER BY id'),
      original:rows('SELECT * FROM assignments WHERE id=?',f.done),
      proposals:rows('SELECT * FROM proposals WHERE assignment=?',f.done),
      comments:rows('SELECT * FROM comments WHERE body=?','Inspect the rock.'),
      attribution:rows('SELECT id,project,created_by,task,goal,designated FROM assignments ORDER BY id'),
      history:rows('SELECT * FROM audit WHERE seq<=? ORDER BY seq',f.auditEnd)
    };
    assert.equal(state.proposals.length,1);
    assert.equal(state.comments[0].author,f.owner);
    assert.ok(state.history.length && state.attribution.length===5);
    assert.equal(state.members.filter(m=>m.project===f.project).length,3);
    return hash(JSON.stringify(state));
  });
}
