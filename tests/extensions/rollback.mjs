// T177 / A17.5. Two isolated clusters. The current schema is never downgraded.
// The old service can bind a socket even on a mismatched database. Keep it
// isolated until the ledger, revocations and adapter positions are reconciled.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {totp} from '../../scripts/account-lab.mjs';
import {withPostgres} from '../../scripts/lab-pg.mjs';
import {locked,record,schema} from '../../scripts/operations/backup.mjs';
import {call,ownerLogin,run,supervised} from '../../scripts/operations/launch.mjs';
import {digest,fence,save,sha,transaction} from '../../scripts/operations/operator.mjs';
import {catalogue,loadImage} from '../../scripts/operations/recovery.mjs';
import {provision,vault} from '../../scripts/operations/rehearsal.mjs';
import {assertPreserved,seedBaseline,snapshot} from './baseline.mjs';
import {publisher} from './signature.mjs';

const priorCommit='6d813f77055237942dd6a4f6346d32f5f1a4780e';
const suffix=process.platform==='win32'?'.exe':'';
const debug=resolve(process.env.CARGO_TARGET_DIR||'target','debug');
const current=join(debug,'psina'+suffix);
const fileHash=file=>sha(readFileSync(file));
let stage='preflight';

// Keep a real owner, MFA and a live session in the pre-upgrade image. This
// identity has a separate studio from the four-product policy fixture.
async function setup(db,prior,profile){
  const tls=join(db.root,'tls');
  const cert=spawnSync(join(debug,'examples','lab-cert'+suffix),[tls],{windowsHide:true,timeout:30000});
  assert.equal(cert.status,0);
  const factor_key_file=join(db.root,'factor-key');
  save(factor_key_file,randomBytes(32));
  const settings={database:{port:db.port,name:'postgres',password_file:profile.runtime},
    listen:'127.0.0.1:0',server_name:'127.0.0.1',ca_file:join(tls,'ca.pem'),factor_key_file,
    certificate_file:join(tls,'cert.pem'),private_key_file:join(tls,'key.pem')};
  const server=join(db.root,'server.json');
  save(server,JSON.stringify(settings));
  const studio='rescue',login='operator',password=randomBytes(32).toString('hex');
  const {token}=run(prior,['bootstrap',profile.migration,studio,login]);
  return supervised(prior,server,async ({base,ca})=>{
    const post=async(path,data)=>{
      const response=await call(base,ca,'/auth/'+path,data);
      assert.equal(response.status,200,path);
      return response;
    };
    const ticket={studio,login,token};
    const {body:{seed,challenge}}=await post('setup',ticket);
    const {body:{codes}}=await post('activate',{...ticket,challenge,password,code:totp(seed)});
    const {cookie,body:{csrf}}=await post('login',{login,password,code:totp(seed,1)});
    const who=await call(base,ca,'/api/v1/whoami',null,cookie,csrf);
    assert.ok(who.status===200 && who.body.data.owner);
    return {server,settings,cookie,csrf,id:who.body.data.id,credentials:{login,password,code:codes[0]}};
  });
}

async function publish(db,migration){
  const author=publisher({db,command:(command,...args)=>run(current,[command,migration,...args])});
  author.pin();
  const hash=author.stage(author.envelope(readFileSync('schemas/extensions/wiki.json')));
  // Use the registry operation in the isolated lab. Preserve the staged
  // source and the actual new type in the sealed post-upgrade image.
  const {rows:[{published}]}=await db.admin.query(
    "SELECT psina.extension_register('owner','surf',$1) AS published",[{digest:hash}]);
  assert.ok(published.product==='studio.wiki' && published.digest===hash);
  return hash;
}

async function move(db,prior,profile,account,original){
  stage='upgrade';
  const updated=run(current,['migrate',profile.migration]);
  assert.ok(updated.schema_version>=41 && updated.applied===updated.schema_version-37);
  assertPreserved(original,await snapshot(db.admin));
  const type=await publish(db,profile.migration);
  stage='block_incompatible_process';
  const rejected=spawnSync(prior,['migrate',profile.migration],{encoding:'utf8',timeout:45000,windowsHide:true});
  assert.ok(rejected.status===1 && !rejected.stdout && rejected.stderr.trim()==='psina: schema_history_mismatch');
  // Rotate before allowing connections. Old credentials cannot be used even
  // during the period when the new application is allowed to write.
  const replacement=randomBytes(32).toString('hex');
  await db.admin.query("ALTER ROLE psina_app LOGIN PASSWORD '"+replacement+"'");
  const settings=structuredClone(account.settings);
  settings.database.password_file=join(db.root,'new-password');
  save(settings.database.password_file,replacement);
  const server=join(db.root,'new-server.json');
  save(server,JSON.stringify(settings));
  const reject=async path=>assert.rejects(supervised(prior,path,()=>assert.fail('Old server admitted')),
    {message:'not_ready'});
  await reject(account.server);
  // Readiness alone, with current credentials and no authentication routes.
  const probe=join(db.root,'health-only.json');
  const health={...settings};
  delete health.factor_key_file;
  save(probe,JSON.stringify(health));
  await reject(probe);
  await supervised(current,server,async ({base,ca})=>{
    assert.equal((await call(base,ca,'/readyz')).status,200);
  });
  stage='late_withdrawal';
  const r=original.access_requests.find(a=>a.principal_id==='dual' && a.project_id==='tide' &&
    a.installation_id==='smelter-a');
  const {rows:[{decision}]}=await db.admin.query(
    "SELECT psina.decide_access('anna',$1,$2,'revoke') AS decision",[r.id,r.version]);
  assert.equal(decision.status,'revoking');
  return {server,type,lateId:r.id,version:updated.schema_version};
}

function revocations(before,latest,lateId){
  // Fail closed on any unexpected decision or missing withdrawal. Use the
  // verified archive rather than trusting a separate list of request IDs.
  const decisions=JSON.parse(latest.tables.access_decisions);
  const known=new Set(before.access_decisions.map(d=>d.decision_id));
  const late=decisions.filter(d=>!known.has(d.decision_id));
  assert.equal(late.length,1);
  assert.ok(late[0].request_id===lateId && late[0].outcome==='revoking' && late[0].actor_id==='anna');
  const pending=decisions.filter(d=>d.outcome==='revoking');
  assert.equal(pending.length,2);
  return {pending,late:late[0],streams:JSON.parse(latest.tables.adapter_streams)};
}

async function reconcile(db,before,journal){
  const {pending,late,streams}=journal;
  const denied=new Set(pending.map(d=>d.request_id));
  const query=async (expression,...args)=>{
    const {rows}=await db.query({text:'SELECT '+expression,values:args,rowMode:'array'});
    assert.equal(rows.length,1);
    return rows[0][0];
  };
  const receipt=await query("psina.decide_access($1,$2,$3,'revoke')",late.actor_id,late.request_id,late.version-1);
  assert.equal(receipt.status,'revoking');
  assert.equal(receipt.version,late.version);
  const recovered=await snapshot(db);
  for(const name of ['links','project_maps','profile_versions','profile_rules','audit_log','receipts','adapter_inventories'])
    assert.equal(digest(recovered[name]),digest(before[name]),name);
  assert.equal(recovered.access_grants.length,before.access_grants.length);
  for(const grant of recovered.access_grants){
    const old=before.access_grants.find(g=>g.id===grant.id);
    assert.equal(grant.request_id,old.request_id);
    assert.equal(grant.live,!denied.has(grant.request_id));
  }
  assert.equal(await query('count(*)::int FROM psina.sessions'),0);
  assert.equal(await query("rolcanlogin FROM pg_roles WHERE rolname='psina_app'"),false);
  const settled=[];
  for(const previous of streams){
    const inst=previous.installation_id;
    const rpc=body=>query('psina.adapter_rpc($1,$2,$3,NULL)',inst,sha('fixture:'+inst),{schema_version:1,...body});
    const ack=({event_id,sequence,generation,pending})=>rpc({action:'ack',event_id,sequence,generation,
      results:pending.map(({request_id,version})=>({request_id,version,outcome:'revoked'}))});
    const current=await query('generation FROM psina.adapter_streams WHERE installation_id=$1',inst);
    assert.ok(current!==null && previous.generation-current<32);
    for(let i=Number(current);i<=previous.generation;i++)await query("psina.queue_adapter($1,'recovery')",inst);
    if(inst==='lode-a'){
      const event=before.adapter_events.find(e=>e.installation_id===inst && e.sent_at && !e.ack_at && e.payload?.pending?.length);
      // 023 rejects the stale ACK with NULL internally. The 022 RPC boundary
      // translates that result to an exception, aborting this subtransaction.
      stage='reject_stale_ack';
      await db.query('SAVEPOINT stale_ack');
      await assert.rejects(ack({...event,pending:event.payload.pending}),
        {code:'P0001',message:'adapter request denied'});
      await db.query('ROLLBACK TO SAVEPOINT stale_ack');
      await db.query('RELEASE SAVEPOINT stale_ack');
      stage='reconcile';
    }
    let confirmed=0;
    for(let i=0;i<5;i++){
      const plan=await rpc({action:'snapshot'});
      assert.ok(plan.generation>previous.generation && plan.sequence>previous.sequence);
      assert.equal(plan.assignments.length,inst==='smelter-a'?1:2);
      assert.ok(!plan.assignments.some(a=>denied.has(a.request_id)));
      if(!plan.event_id){
        assert.equal(plan.pending.length,0);
        settled.push({installation:inst,generation:plan.generation,confirmed});
        break;
      }
      assert.ok(plan.pending.every(d=>d.action==='revoke' && denied.has(d.request_id)));
      assert.equal((await ack(plan)).ok,true);
      confirmed+=plan.pending.length;
    }
  }
  assert.equal(settled.length,4);
  assert.equal(settled.reduce((n,s)=>n+s.confirmed,0),2);
  assert.equal(await query('count(*)::int FROM psina.adapter_streams WHERE last_ack<>sequence'),0);
  const after=await snapshot(db);
  for(const id of denied){
    assert.equal(after.access_requests.find(r=>r.id===id).status,'revoked');
    assert.equal(after.access_grants.find(g=>g.request_id===id).live,false);
  }
  assert.equal(after.access_grants.filter(g=>g.live).length,7);
  return settled;
}

async function recover(fresh,prior,baseline,newer,original,account,moveInfo){
  stage='refuse_incompatible_image';
  const {admin}=fresh;
  const target=await provision(fresh,prior);
  await fence(admin);
  // Keep the new image, including the original revocation IDs and events.
  const journal=await locked(newer,async({read})=>{
    const {image,h}=read();
    assert.equal(h.status,'sealed');
    assert.equal(image.ledger.length,moveInfo.version);
    assert.ok(JSON.parse(image.tables.service_revisions).some(r=>r.digest===moveInfo.type));
    await assert.rejects(loadImage(admin,{...newer,...target},image),{message:'incompatible_schema'});
    return revocations(original,image,moveInfo.lateId);
  });
  stage='restore_isolated_037';
  const result=await locked(baseline,async({read,consume})=>{
    const {image,h}=read();
    assert.equal(h.status,'sealed');
    assert.equal(image.ledger.length,37);
    assert.notEqual(image.source,(await admin.query('SELECT system_identifier::text AS id FROM pg_control_system()')).rows[0].id);
    const restored=await loadImage(admin,{...baseline,...target},image);
    assert.ok(restored.sameData && restored.oldGrantsRevoked);
    stage='reconcile';
    const streams=await transaction(admin,()=>reconcile(admin,original,journal));
    consume(h);
    return {streams,server:restored.server};
  });
  stage='reopen_after_review';
  assert.equal((await schema(admin)).length,37);
  assert.equal((await catalogue(admin)).approval,baseline.approval);
  assert.equal((await admin.query("SELECT to_regclass('psina.service_types') AS t")).rows[0].t,null);
  await admin.query('ALTER ROLE psina_app LOGIN');
  await supervised(prior,result.server,async live=>{
    const old=await call(live.base,live.ca,'/api/v1/whoami',null,account.cookie,account.csrf);
    assert.ok([401,403].includes(old.status));
    assert.equal(await ownerLogin(live,account.credentials),account.id);
  });
  return {streams:result.streams,journalSha256:digest(journal.pending),remaining:7,revoked:2};
}

async function exercise(db,prior,first,second){
  stage='legacy';
  const profile=await provision(db,prior);
  await db.admin.query("SET TIME ZONE 'UTC'");
  assert.equal((await schema(db.admin)).length,37);
  const account=await setup(db,prior,profile);
  const migrator=await db.connect('psina_migrator',db.migratorPassword);
  let original;
  try {
    await migrator.query("SET TIME ZONE 'UTC'");
    original=await seedBaseline(migrator);
  } finally {await migrator.end();}
  const baseline={...first,server:account.server,...await catalogue(db.admin)};
  stage='seal_037';
  await record(db.admin,baseline);
  await record(db.admin,baseline,'seal');
  const moved=await move(db,prior,profile,account,original);
  stage='seal_current';
  const newer={...second,server:moved.server,...await catalogue(db.admin)};
  await fence(db.admin);
  await record(db.admin,newer);
  await record(db.admin,newer,'seal');
  const restored=await withPostgres(fresh=>recover(fresh,prior,baseline,newer,original,account,moved));
  assert.equal((await db.admin.query("SELECT rolcanlogin FROM pg_roles WHERE rolname='psina_app'")).rows[0].rolcanlogin,false);
  return {from:37,to:moved.version,restored:37,typeDigest:moved.type,priorBlocked:true,
    staleSessionDenied:true,sourceFenced:true,baselineSha256:digest(original),...restored};
}

try {
  const prior=resolve(process.env.PSINA_PRIOR);
  const priorSha256=fileHash(prior),binarySha256=fileHash(current);
  assert.notEqual(priorSha256,binarySha256);
  const outcome=await vault(first=>vault(second=>withPostgres(db=>exercise(db,prior,first,second))));
  assert.equal(fileHash(prior),priorSha256);
  assert.equal(fileHash(current),binarySha256);
  const output=JSON.stringify({test:'T177-rollback',commit:process.env.GITHUB_SHA,os:process.platform,
    priorCommit,priorSha256,binarySha256,...outcome});
  if(process.env.RUNNER_TEMP)writeFileSync(join(process.env.RUNNER_TEMP,'extension-rollback.json'),output+'\n',{flag:'wx'});
  console.log(output);
} catch(error) {
  const line=error.stack?.match(/rollback\.mjs:(\d+):/)?.[1]??null;
  const code=/^[A-Z0-9_]{1,32}$/.test(error.code)?error.code:'FAILED';
  console.error(JSON.stringify({test:'T177-rollback',stage,code,line}));
  process.exitCode=1;
}
