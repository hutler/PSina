// The pilot only reads these four scopes. Historical commits and QA ingestion
// use distinct native credentials, never the artist's PSina access token.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdirSync,readFileSync,unlinkSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {isDeepStrictEqual as same} from 'node:util';
import {bin} from './lode-server.mjs';
import {target} from './lode-depot.mjs';
import {hash} from './smelter-store.mjs';
import {inspect} from './shnir-lab.mjs';

export async function commitTask(server,store) {
  const {f,api:tasks,row}=store;
  const task=await tasks.local(f.token,'task.get',{project_id:f.project,task_id:f.task.id});
  assert.equal(task.assignee_id,f.owner);
  const author=row('SELECT author FROM comments WHERE task=? AND body=?',task.id,'Inspect the rock.').author;
  assert.equal(author,f.owner);
  const source={project:f.project,id:task.id,key:task.key,revision:task.revision};
  const {userName,original,admin,dir,upstream,api}=server;
  const post=async(path,body)=>{
    const response=await api(path,{token:admin,body});
    assert.ok([200,201].includes(response.status),path);
  };
  await post('/depots',{name:target.depot});
  await post('/depots',{name:'north'});
  const acl={depot:target.depot,branch:target.branch,subject:{kind:'user',name:userName}};
  await post('/admin/acl',{...acl,path:'**',effect:'allow',level:'write'});
  const cwd=join(dir,'author'),credentials=join(dir,'seed');
  writeFileSync(credentials,original,{mode:0o600,flag:'wx'});
  function cli(cwd,...args) {
    const result=spawnSync(bin('lode'),['--json',...args],{cwd,timeout:45000,windowsHide:true,
      env:{...process.env,LODE_CONFIG_DIR:join(dir,'local-profile'),LODE_SERVER:upstream,
        LODE_TOKEN_FILE:credentials,LODE_PROXY:''}});
    assert.equal(result.status,0,'Lode '+args[0]);
  }
  try {
    cli(dir,'checkout',target.depot,cwd);
    for(const folder of ['Environment','Private']) mkdirSync(join(cwd,'Content',folder),{recursive:true});
    writeFileSync(join(cwd,target.path),JSON.stringify(source));
    writeFileSync(join(cwd,'Content','Private','rock.txt'),'private');
    cli(cwd,'commit','-A','-m',task.key+' QA source');
  } finally {unlinkSync(credentials);}
  await post('/admin/acl',{...acl,path:'Content/Private/**',effect:'deny',level:'read'});
  const check=async()=>{
    const r=await api('/depots/game/revisions/2',{token:admin});
    assert.equal(r.status,200);
    assert.equal(r.data.author.name,userName);
    assert.equal(row('SELECT author FROM comments WHERE task=? AND body=?',task.id,'Inspect the rock.').author,author);
    return hash(JSON.stringify(r.data));
  };
  return {source,author,check,history:await check()};
}

// Check the same delivery twice: through the scoped file download and directly
// against the native channel's exact attempted run, report and sealed blobs.
export function packageEvidence(store,entry,bytes,expected) {
  assert.ok(bytes.equals(Buffer.from(expected)) && bytes.length===entry.size && hash(bytes)===entry.sha256);
  const records=store.select(`SELECT e.pipeline_id,e.actor,e.package,e.created_at,r.agent_id,a.sha256 AS report
    FROM channel_events e JOIN channel_heads h USING(id,project,channel)
    JOIN runs r USING(run_id,attempt_id,pipeline_id)
    JOIN artifacts a USING(run_id,attempt_id,job_id)
    WHERE e.id=? AND e.project='tide' AND e.channel='qa' AND e.action='assign'
      AND e.run_id=? AND e.attempt_id=? AND e.sha256=? AND e.size=?
      AND r.current=1 AND r.status='succeeded' AND a.path='game.jsonl'`,
    entry.event,entry.run,entry.attempt,entry.sha256,entry.size);
  assert.equal(records.length,1);
  const [record]=records;
  assert.equal(record.actor,'publisher');
  assert.ok(record.agent_id);
  assert.match(record.report,/^[0-9a-f]{64}$/);
  const raw=readFileSync(join(store.root,'artifacts',record.report));
  assert.equal(hash(raw),record.report);
  const report=raw.toString().trim().split('\n').map(line=>JSON.parse(line));
  const build=report.find(r=>r.event==='build'),result=report.find(r=>r.event==='result').status;
  assert.ok(build.engine && build.package===record.package && build.sha256===entry.sha256);
  assert.equal(result,'passed');
  return {...record,result,release:build.engine};
}

export async function publishSummary({root,api,f,record,entry,summary,subject}) {
  // Match Shnir's native Smelter importer. A .bin fixture is not a PE image,
  // and a runner's OS does not establish a package's target platform.
  const platform=record.package.endsWith('.exe')?'windows-x64':'unknown';
  const project='tide',instance='smelter';
  // Shnir uses this identity tuple to disambiguate retries in the same project.
  const build_id=hash(JSON.stringify([instance,project,entry.run,entry.attempt,'game.jsonl',0]));
  const manifest={schema_version:1,project_id:project,release:record.release,build_id,platform,channel:'qa',
    ci:{provider:'smelter',instance,project,run_id:entry.run,attempt_id:entry.attempt},
    package:{name:record.package,size:entry.size,sha256:entry.sha256},report_sha256:record.report,
    sources:[{kind:'lode',root:'assets',instance:'lode-sq',depot:target.depot,branch:target.branch,
      revision:target.revision}]};
  const event_id='sm-'+build_id;
  const event={schema_version:1,event_id,kind:'diagnostic',severity:'error',environment:'ci',
    occurred_at:new Date(record.created_at).toISOString(),build_id,attachments:[],channel:'qa',
    message:'Smelter '+record.result,tags:{report_sha256:record.report,result:record.result}};
  const aggregate=async count=>{
    const result=await summary.run('summary');
    assert.ok(same(result,{items:[{severity:'error',count}]}),'Unexpected Shnir disclosure');
  };
  await aggregate(2);
  await assert.rejects(api.local(f.ingest,'publish',manifest),{code:'denied'});
  assert.equal((await api.local(f.publisher,'publish',manifest)).created,true);
  assert.equal((await api.local(f.publisher,'publish',manifest)).created,false);
  await assert.rejects(api.local(f.publisher,'import-smelter',{...event,
    tags:{...event.tags,report_sha256:'0'.repeat(64)}}),{code:'denied'});
  await aggregate(2);
  assert.equal((await api.local(f.publisher,'import-smelter',event)).status,202);
  await aggregate(3);
  const imported=inspect(root,`SELECT e.issue,e.trust,b.manifest FROM events e
    JOIN builds b ON b.project=e.project AND b.id=json_extract(e.payload,'$.build_id')
    WHERE e.id=? AND e.project='tide' AND b.id=?`,event_id,build_id);
  assert.equal(imported.length,1);
  const [saved]=imported;
  assert.ok(saved.trust==='trusted' && saved.issue);
  const data=JSON.parse(saved.manifest);
  for(const key of ['sources','ci','package','report_sha256','channel','release','platform'])
    assert.deepEqual(data[key],manifest[key]);
  const actions=inspect(root,`SELECT action,actor,subject FROM audit WHERE project='tide'
    AND action IN ('register_build','import_smelter','psina.summary')`);
  for(const [action,actor,id] of [['register_build','build',build_id],['import_smelter','build',event_id],
    ['psina.summary','artist',subject]])
    assert.ok(actions.some(a=>a.action===action && a.actor===actor && a.subject===id),action);
  return {build_id,event_id,issue:saved.issue,report_sha256:record.report,trust:saved.trust,
    summaryBefore:2,summaryAfter:3,publisher:'build',reader:'artist'};
}
