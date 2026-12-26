// A02: all identities, credentials, clocks and the PostgreSQL cluster are disposable.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { join,resolve } from 'node:path';
import { totp, withAccounts } from './account-lab.mjs';

const secret=()=>randomBytes(24).toString('base64url');
const ok=async (promise,label)=>{
  const response=await promise;
  assert.equal(response.status,200,label);
  return response.body;
};
const denied=async (promise,label)=>assert.equal((await promise).status,403,label);
const studio='tide';
await withAccounts(async ({client,db,bootstrap,logs,restart})=>{
  const sql=(q,args)=>db.migrator.query(q,args);
  const consoleCall=(mode,...args)=>{
    const bin=resolve('target/debug',process.platform==='win32'?'psina.exe':'psina');
    const p=spawnSync(bin,[mode,join(db.root,'migrate.json'),...args],{encoding:'utf8',windowsHide:true,timeout:15000});
    if (p.status===1 && !p.stdout) return null;
    assert.equal(p.status,0,mode);
    return JSON.parse(p.stdout);
  };
  const make=async (login,token,action='activate')=>{
    const params={studio,login,token};
    const {seed,challenge}=await ok(client().post('setup',params),'prepare '+action);
    const password=secret();
    const data={...params,challenge,code:totp(seed),password};
    const {codes}=await ok(client().post(action,data),action);
    await denied(client().post(action,data),'replay '+action);
    if(action!=='emergency-enroll') assert.equal(new Set(codes).size,10);
    return {login,password,seed,codes};
  };
  const login=(c,a,code)=>c.post('login',{login:a.login,password:a.password,code});
  const owner=await make('owner',bootstrap(studio,'owner'));
  await restart();
  assert.throws(()=>bootstrap(studio,'again'),/bootstrap_denied/);
  const race=async (a,code)=>{
    const clients=[client('one'),client('two')];
    const results=await Promise.all(clients.map(c=>login(c,a,code)));
    assert.deepEqual(results.map(r=>r.status).sort(),[200,403]);
    await denied(login(client(),a,code),'accepted code cannot be replayed');
    return clients[results.findIndex(r=>r.status===200)];
  };
  const lead=await race(owner,totp(owner.seed,1));
  const other=await race(owner,owner.codes[0]);
  const fresh=(await ok(lead.post('codes'),'replace set')).codes;
  assert.equal(new Set(fresh).size,10);
  await denied(login(client(),owner,owner.codes[1]),'old set');
  assert.equal((await sql('SELECT count(*)::int AS n FROM psina.backup_codes')).rows[0].n,10);
  const saved=(await sql('SELECT sealed FROM psina.factors')).rows[0].sealed;
  assert.equal(saved.length,48);
  const bad=Buffer.from(saved);
  bad[0]^=1;
  await sql('UPDATE psina.factors SET sealed=$1,last_step=0',[bad]);
  await denied(login(client(),owner,totp(owner.seed,1)),'corrupt sealed factor');
  await sql('UPDATE psina.factors SET sealed=$1,last_step=0',[saved]);
  await sql('TRUNCATE psina.login_attempts');
  console.log(JSON.stringify({totpRace:[200,403],backupRace:[200,403],newSet:10,oldSetDenied:true}));

  const devices=async c=>(await ok(c.post('sessions'),'list devices')).devices;
  const list=await devices(lead);
  assert.equal(list.length,2);
  assert(list.every(d=>d.browser && d.source==='127.0.0.1' && d.created && d.last));
  const id=list.find(d=>!d.current).id;
  for (const extra of [{'X-CSRF':null},{'X-CSRF':'unrelated'},{Origin:'https://other.invalid'},
      {Origin:null},{'X-PSina':null}]) {
    await denied(lead.post('revoke',{id},extra),'browser protection');
  }
  assert.equal((await devices(other)).length,2);
  await ok(lead.post('revoke',{id}),'one device');
  await denied(other.post('sessions'),'revoked browser');
  assert.equal((await devices(lead)).length,1);
  const old=client();
  old.cookie=lead.cookie;
  old.csrf=lead.csrf;
  await ok(login(lead,owner,fresh[0]),'same browser sign in');
  assert(lead.cookie!==old.cookie);
  await denied(old.post('sessions'),'rotated ID');
  await sql("UPDATE psina.sessions SET mfa=clock_timestamp()-interval '5 minutes'");
  await denied(lead.post('invite',{login:'artist'}),'MFA boundary');
  await ok(lead.post('reauth',{code:totp(owner.seed)}),'refresh MFA');
  const {token}=await ok(lead.post('invite',{login:'artist'}),'invite artist');
  const worker=await make('artist',token);
  await ok(lead.post('confirm',{login:'artist'}),'approve activation');
  for(const [field,period] of [['seen','30 minutes'],['created','8 hours']]){
    const c=client();
    await ok(login(c,worker,worker.codes.shift()),'new browser');
    const mine=(await devices(c)).find(x=>x.current);
    await sql("UPDATE psina.sessions SET "+field+"=clock_timestamp()-$2::text::interval WHERE id::text=$1",[mine.id,period]);
    await denied(c.post('sessions'),'expired '+field);
  }
  const left=client(), right=client();
  await ok(login(left,worker,worker.codes.shift()),'left');
  await ok(login(right,worker,worker.codes.shift()),'right');
  await ok(left.post('logout-all'),'logout all');
  await denied(right.post('sessions'),'global revoke');
  console.log(JSON.stringify({csrf:true,rotate:true,oneRevoked:true,allRevoked:true,expiredMinutes:[5,30,480]}));

  const lost=client();
  await ok(login(lost,worker,worker.codes.shift()),'before loss');
  await denied(lead.post('approve',{login:'artist'}),'no identity proof');
  assert.equal(consoleCall('identify','owner','in_person'),null);
  assert.equal(consoleCall('identify','artist','unsupported'),null);
  assert(consoleCall('identify','artist','in_person').verified);
  await denied(lost.post('approve',{login:'artist'}),'no self-approval');
  const reset=await ok(lead.post('approve',{login:'artist'}),'independent approval');
  const restored=await make('artist',reset.token,'recover');
  await denied(lost.post('sessions'),'old session');
  await denied(login(client(),worker,restored.codes[0]),'old password');
  await denied(login(client(),restored,worker.codes.shift()),'old backup');
  await sql("UPDATE psina.factors SET last_step=0 WHERE principal_id=(SELECT principal_id FROM psina.local_accounts WHERE login='artist')");
  const oldCode=[-1,0,1].map(n=>totp(worker.seed,n)).find(x=>![-1,0,1].some(n=>x===totp(restored.seed,n)));
  await denied(login(client(),restored,oldCode),'old factor');
  const active=client();
  await ok(login(active,restored,restored.codes[0]),'restored worker');
  const binding={login:'artist',studio:'rotation',token:active.csrf};
  const pairing=await ok(active.post('setup',binding),'rotation challenge');
  const replacement={...binding,challenge:pairing.challenge,password:restored.password,code:totp(pairing.seed)};
  await denied(active.post('rotate',{...replacement,password:secret()}),'rotation requires password');
  const rotated=await ok(active.post('rotate',replacement),'rotate');
  assert.equal(rotated.codes.length,10);
  assert(!active.cookie);
  await denied(login(client(),restored,restored.codes[1]),'old backup after rotation');
  await ok(login(client(),restored,rotated.codes[0]),'new backup after rotation');

  const emergency=await make('emergency',consoleCall('emergency-setup').token,'emergency-enroll');
  assert.equal(consoleCall('emergency-setup'),null);
  const rescue=client();
  const proof={login:'owner',password:emergency.password,code:totp(emergency.seed,1)};
  await denied(rescue.post('emergency',{...proof,password:secret()}),'requires separate password');
  await denied(rescue.post('emergency',{...proof,code:'invalid'}),'requires MFA');
  const ticket=await ok(rescue.post('emergency',proof),'emergency MFA');
  assert(!rescue.cookie && !rescue.csrf);
  await denied(rescue.post('emergency',proof),'emergency replay');
  await denied(rescue.post('invite',{login:'ghost'}),'no account privileges');
  assert.equal((await sql("SELECT count(*)::int AS n FROM psina.principals")).rows[0].n,2);
  const back=await make('owner',ticket.token,'recover');
  await denied(lead.post('sessions'),'owner session before rescue');
  await ok(login(lead,back,back.codes[0]),'restored owner');
  assert((await ok(lead.post('sessions'),'owner rights')).owner);
  await assert.rejects(sql("UPDATE psina.memberships SET status='revoked',version=version+1 WHERE role='owner'"),{code:'23514'});
  const audit=(await sql("SELECT id,action,reason FROM psina.auth_events WHERE action IN ('activate','identify','approve_reset','recover','emergency_login') ORDER BY happened_at")).rows;
  assert.deepEqual(audit.filter(x=>x.action==='recover' && x.reason!=='denied').map(x=>x.reason),['in_person','emergency_mfa']);
  for(const value of [reset.token,emergency.password,emergency.seed,ticket.token,owner.seed,back.password]){
    assert(!(JSON.stringify(audit)+logs()).includes(value),'secret leaked');
  }
  console.log(JSON.stringify({workerRecovered:true,emergencyScoped:true,lastOwnerProtected:true,events:audit.filter(x=>x.reason!=='denied')}));
});
