// Private stdio harness for the pinned shnir-ops executable. Do not copy
// child output to CI logs. Test credentials live in memory only.
import assert from 'node:assert/strict';
import {fork,spawn} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {DatabaseSync} from 'node:sqlite';

export const sha=data=>createHash('sha256').update(data).digest('hex');
export const marker=()=>randomBytes(16).toString('hex');
const environment=()=>Object.fromEntries(Object.entries(process.env)
  .filter(([k])=>/^(path|systemroot|windir|temp|tmp|tmpdir|home|userprofile)$/i.test(k)));

// Keep CLI output private even on assertion failures involving raw fixtures.
export async function cli(session,...args) {
  const child=fork(new URL('../adapters/shnir/cli.mjs',import.meta.url),args,
    {silent:true,execArgv:[],env:environment(),windowsHide:true});
  const stopped=once(child,'close');
  let output='',errors=0;
  child.stdout.setEncoding('utf8').on('data',s=>output+=s);
  child.stderr.on('data',chunk=>errors+=chunk.length);
  child.once('message',async({action,args,path})=>{
    let response;
    try {
      const data=await (action==='open'?session.open(path):session.run(action,args));
      response={ok:true,data};
    } catch { response={ok:false}; }
    if(child.connected) child.send(response);
  });
  const [code]=await stopped;
  assert.equal(errors,0);
  if(code===1 && output==='{"error":"denied"}\n') throw Object.assign(Error('Shnir denied'),{code:'denied'});
  assert.equal(code,0);
  try { return JSON.parse(output); }
  catch { throw Error('Invalid CLI response'); }
}

export async function embed(root,legacy,test) {
  const base=legacy?(process.env.SHNIR_OLD||'legacy'):(process.env.SHNIR_NEW||'product');
  const exe=resolve(base,'target/debug/examples','shnir_lab'+(process.platform==='win32'?'.exe':''));
  const child=spawn(exe,[root],{windowsHide:true,stdio:['pipe','pipe','pipe'],
    env:environment()});
  const stopped=once(child,'close');
  child.stderr.resume();
  child.stdin.on('error',()=>{});
  const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  let end=Promise.resolve();
  function invoke(message) {
    const job=end.then(async()=>{
      child.stdin.write(JSON.stringify(message)+'\n');
      const line=await lines.next();
      if(line.done) throw Error('Shnir driver stopped');
      let response;
      try { response=JSON.parse(line.value); }
      catch { throw Error('Invalid Shnir response'); }
      if(response.error) throw Object.assign(Error('Shnir denied'),{code:'denied'});
      return response.data;
    });
    end=job.catch(()=>{});
    return job;
  }
  const api={
    local:(token,op,input={},project='tide',cookie=false)=>invoke({token,op,input,project,cookie}),
    call:(op,input)=>invoke({op,input,bridge:true}),
    sha256:sha(readFileSync(exe)),
  };
  try {return await test(api);}
  finally {
    child.stdin.end();
    const [code]=await stopped;
    assert.equal(code,0,'Shnir driver exit');
  }
}

export function inspect(root,sql,...args) {
  const db=new DatabaseSync(join(root,'shnir.db'),{readOnly:true});
  try {return db.prepare(sql).all(...args);}
  finally {db.close();}
}

export function history(root,limit) {
  const entries=inspect(root,'SELECT * FROM history ORDER BY rowid');
  assert.ok(entries.some(r=>r.actor==='artist' && r.status==='Investigating'));
  return sha(JSON.stringify({entries,
    audit:inspect(root,'SELECT * FROM audit WHERE seq<=? ORDER BY seq',limit)}));
}

export async function seed(root) {
  return embed(root,true,async api=>{
    const {local}=api,admin=marker();
    assert.equal(await local(admin,'version'),4);
    await local(admin,'init');
    const expires=Math.floor(Date.now()/1000)+86400;
    const issue=async(actor_id,role,project='tide',raw=false)=>
      (await local(admin,'issue',{actor_id,role,expires,raw,...(role==='agent'?{owner:'artist'}:{})},project)).token;
    const ingest=await issue('sender','ingest'),publisher=await issue('build','publisher');
    const operator=await issue('artist','operator','tide',true);
    const reader=await issue('north-reader','reader','north');
    const agent=await issue('assistant','agent');
    const opSession=await local(operator,'session');
    const otherSession=await local(reader,'session',{},'north');
    const adminSession=await local(admin,'session');
    const event=await local(ingest,'ingest',{event:'legacy',marker:marker()});
    await local(operator,'change',{issue:event.issue});
    const files={event:'synthetic',marker:marker(),files:true,'private-dump':marker(),'private-log':marker()};
    assert.equal((await local(ingest,'ingest',files)).status,202);
    const north=await issue('north-sender','ingest','north');
    const northEvent={event:'private-north',marker:marker(),files:true,'private-dump':marker(),'private-log':marker()};
    await local(north,'ingest',northEvent,'north');
    const limit=inspect(root,'SELECT max(seq) n FROM audit')[0].n;
    return {admin,ingest,publisher,operator,reader,agent,opSession,otherSession,adminSession,files,northEvent,
      expires,limit,before:history(root,limit),legacy:api.sha256};
  });
}
