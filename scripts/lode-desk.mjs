// T105 runs the real Desk application service. The testing Ui sends open_url
// requests through a private pipe. No CLI sign-in or shared credential store.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtempSync,readdirSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {follow} from './lode-cli.mjs';

function harness() {
  if(process.env.LODE_DESK_TEST) return resolve(process.env.LODE_DESK_TEST);
  const target=resolve('target/desk/debug');
  const tests=readdirSync(target,{recursive:true,withFileTypes:true})
    .filter(f=>f.isFile() && /^psina-[a-f0-9]+(?:\.exe)?$/.test(f.name));
  assert.equal(tests.length,1,'Build one Desk psina test or set LODE_DESK_TEST');
  return join(tests[0].parentPath,tests[0].name);
}

export async function testDesk(servers,db) {
  const [a,b]=servers;
  assert.notEqual(a.site.subject,b.site.subject);
  const home=mkdtempSync(join(db.root,'lode-desk-'));
  const env=Object.fromEntries(Object.entries(process.env)
    .filter(([k])=>/^(path|systemroot|windir|comspec|pathext)$/i.test(k)));
  Object.assign(env,{TEMP:home,TMP:home,TMPDIR:home,HOME:home,USERPROFILE:home,
    LODE_CONFIG_DIR:join(home,'config')});
  const child=spawn(harness(),['--ignored','--nocapture','--exact','psina_sessions'],{
    env,cwd:home,stdio:['pipe','pipe','pipe'],timeout:90000,windowsHide:true});
  // Do not surface raw test diagnostics or browser addresses on failure.
  child.stderr.resume();
  child.stdin.on('error',()=>{});
  const stopped=once(child,'close');
  const lines=createInterface({input:child.stdout,crlfDelay:Infinity});
  const steps=['OPEN','OPEN','REVOKE','RESTORE','OPEN','DONE'];
  const visits=[a,b,b];
  let revoked=false;
  try {
    child.stdin.write(JSON.stringify(servers.map(s=>[s.origin,s.userName]))+'\n');
    for await(const line of lines) {
      if(!line.startsWith('DESK_TEST '))continue;
      const [,step,url]=line.split(' ');
      assert.equal(step,steps.shift(),'Unexpected Desk command');
      if(step==='OPEN') {
        try {await follow(visits.shift(),url);}
        catch {throw Error('Desk browser round trip failed');}
      }
      if(step==='REVOKE') {
        await b.site.revoke(b.site.loginTarget);
        revoked=true;
        child.stdin.write('READY\n');
      }
      if(step==='RESTORE') {
        await b.site.grant(b.site.loginTarget);
        revoked=false;
        child.stdin.write('READY\n');
      }
    }
    const [exit]=await stopped;
    assert.equal(exit,0,'Desk test failed before '+(steps[0]??'exit'));
    assert.equal(steps.length,0,'Incomplete Desk test protocol');
    console.log(JSON.stringify({T105:'desk',servers:2,subjects:2,signIns:3,isolatedLogout:true,
      profileSwitch:true,staleSessionDenied:true,reauthenticationRequired:true}));
  } finally {
    if(child.exitCode===null && child.signalCode===null) child.kill();
    await stopped;
    if(revoked)await b.site.grant(b.site.loginTarget);
  }
}
