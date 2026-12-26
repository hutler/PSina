import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {DatabaseSync} from 'node:sqlite';

const repo=resolve('product');
const binary=join(repo,'target/debug',process.platform==='win32'?'smelter.exe':'smelter');
const env=Object.fromEntries(Object.entries(process.env)
  .filter(([k])=>/^(path|home|userprofile|systemroot|windir|comspec|temp|tmp|tmpdir|pathext)$/i.test(k)));
export const hash=v=>createHash('sha256').update(v).digest('hex');

// The fixture runs the original registration, submission, artifact, report
// validator, completion and channel assignment paths on an empty directory.
export function seed(parent) {
  const root=mkdtempSync(join(parent,'smelter-'));
  const r=spawnSync('cargo',['test','--locked','-p','smelter','--bin','smelter',
    'server::channels::tests::psina_seed','--','--ignored','--exact'],{cwd:repo,stdio:'inherit',
    windowsHide:true,env:{...process.env,SMELTER_SEED:root},timeout:240000});
  assert.equal(r.status,0,'Native Smelter seed');
  function select(sql,...args) {
    const db=new DatabaseSync(join(root,'smelter.db'),{readOnly:true});
    try {return db.prepare(sql).all(...args);}
    finally {db.close();}
  }
  const schema=()=>select('PRAGMA user_version')[0].user_version;
  assert.equal(schema(),9);
  const old=select('SELECT run_id FROM runs ORDER BY rowid').map(r=>r.run_id);
  assert.equal(old.length,4);
  const mark=select('SELECT max(seq) n FROM channel_events')[0].n;
  const snapshot=()=>hash(JSON.stringify([
    ...['runs','game_reports','artifacts','diagnostic_attempts'].map(table=>
      select('SELECT * FROM '+table+' WHERE run_id IN (?,?,?,?) ORDER BY rowid',...old)),
    select('SELECT * FROM pipelines WHERE pipeline_id IN (SELECT pipeline_id FROM runs WHERE run_id IN (?,?,?,?)) ORDER BY rowid',...old),
    select('SELECT * FROM channel_events WHERE seq<=? ORDER BY seq',mark)
  ]));
  const baseline=snapshot();
  const token=role=>readFileSync(join(root,role+'.token'),'utf8').trim();
  return {root,select,schema,token,baseline,checkHistory(){assert.equal(snapshot(),baseline);},
    sha256:hash(readFileSync(binary))};
}

export function assertFenced(root) {
  const r=spawnSync(binary,['--data-dir',root,'serve','--listen','127.0.0.1:0'],
    {encoding:'utf8',env,timeout:15000,windowsHide:true});
  assert.ok(r.status>0 && r.stderr.includes('unsupported server schema 10'),'Legacy server must reject managed data');
}

export function launch(root) {
  const child=spawn(binary,['psina-stdio',root],{stdio:['pipe','pipe','inherit'],env,windowsHide:true});
  const exit=once(child,'close');
  child.stdin.on('error',()=>{});
  const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  let end=Promise.resolve();
  function call(body) {
    const input=JSON.stringify(body)+'\n';
    const result=end.then(async()=>{
      child.stdin.write(input);
      const item=await lines.next();
      if(item.done) throw Error('Smelter pipe closed');
      const reply=JSON.parse(item.value);
      if(!reply.ok) throw Object.assign(Error('Smelter rejected '+body.op),{code:'denied'});
      return reply.data;
    });
    end=result.catch(()=>{});
    return result;
  }
  return {call,async close(){
    await end;
    child.stdin.end();
    assert.equal((await exit)[0],0,'Smelter host exit');
  }};
}
