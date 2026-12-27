import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {profiles,run} from './run.mjs';
import {createDriver} from '../example/probe.mjs';

const cli=fileURLToPath(new URL('./cli.mjs',import.meta.url));
const probe=fileURLToPath(new URL('../example/probe.mjs',import.meta.url));
function command(flags,status,driver=[probe]){
  const child=spawnSync(process.execPath,[cli,...flags,'--',process.execPath,...driver],{
    windowsHide:true,timeout:30000,encoding:'utf8'
  });
  assert.equal(child.status,status);
  assert.equal(child.stderr,'');
  assert.doesNotMatch(child.stdout,/Bearer|eyJ[\w-]+\.|-----BEGIN|https?:|not-visible-|CONTROL_VALUE/);
  return JSON.parse(child.stdout);
}

test('reference wiki over actual JSON Lines, full and login-only profiles',()=>{
  const all=command(['--profiles',profiles.join(',')],0);
  assert.ok(all.ok);
  assert.deepEqual(all.passed,profiles);
  assert.deepEqual(all.unverified,[]);
  assert.ok(all.checks.length>=30 && all.checks.every(c=>c.status==='passed'));
  const one=command(['--profiles','login'],0);
  assert.deepEqual(one.passed,['login']);
  assert.deepEqual(one.not_applicable,['managed','events','widget']);
});

test('undeclared requirements and unsupported probes block a profile',async()=>{
  const partial=command(['--profiles','login','--required','login,managed'],1);
  assert.equal(partial.ok,false);
  assert.deepEqual(partial.missing,['managed']);
  assert.ok(partial.unverified.includes('managed.ack'));
  const report=await run({declared:['widget'],invoke:async()=>({error:'unsupported'})});
  assert.deepEqual(report.missing,['widget']);
  assert.equal(report.ok,false);
  assert.ok(report.unverified.includes('widget.init'));
});

test('child output is not a report, no echo of driver messages',()=>{
  const failure=command(['--profiles','login'],2,['-e',
    'console.error("CONTROL_VALUE"); console.log(JSON.stringify({ok:true}));']);
  assert.equal(failure.ok,false);
  assert.equal(failure.error,'transport');
  assert.deepEqual(failure.missing,['login']);
  assert.equal(command(['--profiles','login,unknown'],2).error,'invalid_arguments');
});

// These are deliberately faulty processing rules, never options on the example.
// Each wraps the real SDK driver and changes only one observable behaviour.
async function reject(profile,at,defect){
  const driver=createDriver();
  try{
    const report=await run({declared:[profile],invoke:r=>defect(r,driver.invoke)});
    assert.equal(report.ok,false);
    assert.deepEqual(report.failed,[profile]);
    assert.deepEqual(report.checks.at(-1),{id:profile+'.'+at,status:'failed'});
    assert.ok(!/not-visible-|CONTROL_VALUE|eyJ[\w-]+\./.test(JSON.stringify(report)));
  }finally{driver.close();}
}

test('wrong audience receives a local session',async()=>{
  let client;
  await reject('login','audience',async(r,dispatch)=>{
    if(r.op==='init')client=r.client_id;
    if(r.op==='login.finish'){
      const claims=JSON.parse(Buffer.from(r.id_token.split('.')[1],'base64url').toString());
      if(claims.aud!==client)return {session:'CONTROL_VALUE',expires_at:claims.exp};
    }
    return dispatch(r);
  });
});
test('project is silently widened',()=>reject('managed','scope',(r,dispatch)=>{
  if(r.op==='managed.check')r.target.project_id='tide';
  return dispatch(r);
}));
test('duplicate delivery produces duplicate rows',async()=>{
  let previous,duplicate=false;
  await reject('events','deduplicate',async(r,dispatch)=>{
    const response=await dispatch(r);
    if(r.op==='events.append' && response.sequence){
      duplicate=previous===r.event.event_id;
      previous=r.event.event_id;
    }
    if(r.op==='events.list' && duplicate){
      response.items.push(...response.items);
      response.total=response.items.length;
    }
    return response;
  });
});
test('a private title leaks outside the filtered list',async()=>{
  let title;
  await reject('widget','privacy',async(r,dispatch)=>{
    const response=await dispatch(r);
    if(r.op==='widget.put' && r.article.id==='hidden')title=r.article.title;
    if(r.op==='widget.list' && title)response.last_title=title;
    return response;
  });
});
