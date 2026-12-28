// T227 / PSina-nmt. A fresh private issuer, real OIDC grants and application
// connections kept in explicit transactions so that locks are observable.
import {race} from './upgrade-race.mjs';
import {createHash,createHmac} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {createClient} from '../../../examples/oidc/client.mjs';
import {exchange,withAccounts} from '../../../scripts/account-lab.mjs';
import {check,guarded,scale} from '../../../scripts/load/common.mjs';
import {seed} from '../../../scripts/load/fixture.mjs';
import {peer} from '../../../scripts/mtls.mjs';

const stabilization='future last_contact (+5 minutes) in disposable database only';

// seed() holds the TOTP key as base64, not the setup screen's base32.
function code(seed){
  const step=Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const mac=createHmac('sha1',Buffer.from(seed,'base64')).update(step).digest();
  return String((mac.readUInt32BE(mac[19]&15)&0x7fffffff)%1000000).padStart(6,'0');
}

async function authenticate(lab,fixture,rp,index){
  const browser=lab.client();
  const principal_id='person'+index;
  const response=await browser.post('login',{login:principal_id,password:fixture.password,
    code:code(fixture.seeds[index])});
  check(response.status===200 && browser.cookie,'login');
  const attempt=await rp.start();
  const auth=await exchange(attempt.url,lab.ca,'GET',{Cookie:browser.cookie});
  check([302,303].includes(auth.status),'authorize');
  const {accessToken,claims}=await rp.finish(attempt,auth.headers.location);
  check(claims.sub===principal_id,'identity');
  const hash=createHash('sha256').update(accessToken).digest();
  return {hash,accessToken,body:{schema_version:1,action:'check',principal_id,
    local_id:'local'+index,project_id:'project'+index,object_type:'path',object_id:'asset0',
    operation:'path.read'}};
}

async function snapshot(channel){
  const {status,body}=await channel.post('load',{schema_version:1,action:'snapshot'});
  check(status===200 && body.snapshot && body.mode==='managed' && body.installation==='load' &&
    body.event_id && !body.pending.length && body.assignments.length===scale.grants,'snapshot');
  const {generation,sequence,event_id}=body;
  const receipt=await channel.post('load',{schema_version:1,action:'ack',event_id,generation,sequence,results:[]});
  check(receipt.status===200 && receipt.body.ok===true,'ack');
  return {generation,sequence};
}

async function exercise(lab){
  const {db}=lab;
  const channel=peer(lab,'b');
  const fixture=await seed(db.admin,readFileSync(join(db.root,'factor-key')),
    readFileSync(join(db.root,'tls','b-cert.pem')));
  const rp=await createClient({issuer:lab.base,ca:lab.ca,clientId:fixture.clientId,
    clientSecret:fixture.clientSecret,redirectUri:fixture.redirectUri});
  const initial=await snapshot(channel);
  const alice=await authenticate(lab,fixture,rp,0),bob=await authenticate(lab,fixture,rp,1);
  const second=await db.connect('psina_app',db.appPassword);
  const writer=await db.connect('psina_app',db.appPassword);
  const readers=[db.app,second];
  for(const client of [...readers,writer]){
    const {rows:[row]}=await client.query(`SELECT current_user='psina_app'
      AND has_function_privilege('psina.adapter_rpc(text,text,jsonb,bytea)','EXECUTE')
      AND NOT has_function_privilege('psina.check_adapter(text,jsonb,bytea)','EXECUTE')
      AND NOT has_function_privilege('psina.queue_adapter(text,text)','EXECUTE')
      AND NOT has_table_privilege('psina.adapter_streams','UPDATE') AS ok`);
    check(row.ok,'application_acl');
  }
  // Mirror the production dispatch: the access token itself never enters SQL.
  async function decide(client,who,cursor,expected,current=cursor){
    const {rows:[{answer}]}=await client.query(
      "SELECT psina.adapter_rpc('load',$1,$2::jsonb,$3) AS answer",
      [channel.fingerprint,{...who.body,...cursor},who.hash]);
    check(answer.allowed===expected && answer.read===true &&
      answer.sequence===current.sequence && answer.generation===current.generation &&
      (expected?answer.ttl_ms>0 && answer.ttl_ms<=60000:answer.ttl_ms===0),'decision');
  }
  for(const marker of [null,'-1 hour']){
    const {rows:[{before}]}=await db.migrator.query(`UPDATE psina.adapter_streams
      SET last_contact=clock_timestamp()+$1::interval WHERE installation_id='load'
      RETURNING clock_timestamp()::text AS before`,[marker]);
    await decide(db.app,alice,initial,true);
    const {rows:[row]}=await db.migrator.query(`SELECT last_contact BETWEEN $1::timestamptz
      AND clock_timestamp() AS refreshed FROM psina.adapter_streams WHERE installation_id='load'`,[before]);
    check(row.refreshed,'heartbeat_refresh');
  }

  if(process.argv.includes('--pressure')){
    const {pressure}=await import('./pressure-queue.mjs');
    await pressure(lab,fixture,code,channel,alice,initial);
  }
  if(process.argv.includes('--race'))await race(db,c=>decide(c,alice,initial,true));

  // This fixture value keeps the read branch deterministic even on a slow
  // runner. It affects neither the token lifetime nor the grant timestamps.
  const {rows:[stamp]}=await db.migrator.query(`UPDATE psina.adapter_streams
    SET last_contact=clock_timestamp()+interval '5 minutes' WHERE installation_id='load'
    RETURNING last_contact::text AS marker`);
  const open=new Set();
  let pending,settled=false;
  async function blocker(){
    // The deadline only bounds a broken test. Success requires PostgreSQL to
    // identify a real blocker, never just a fixed delay without a reply.
    const deadline=performance.now()+6000;
    while(!settled && performance.now()<deadline){
      const {rows:[row]}=await db.admin.query('SELECT pg_blocking_pids($1) AS blockers',[writer.processID]);
      const blocking=[...open].find(c=>row.blockers.includes(c.processID));
      if(blocking)return blocking;
      await delay(10);
    }
    check(false,'missing_stream_lock');
  }
  try{
    for(const [index,client] of readers.entries()){
      await client.query('BEGIN');
      open.add(client);
      await client.query("SET LOCAL lock_timeout='3s'");
      await decide(client,index===0?alice:bob,initial,true);
    }
    // Both checks have completed without either transaction being released.
    // Use the issuer's revocation statement. The real push_logout trigger
    // must queue a new generation and wait for each reader independently.
    pending=Promise.allSettled([writer.query(`UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
      WHERE client_id=$1 AND access_hash=$2 AND revoked_at IS NULL`,[fixture.clientId,alice.hash])])
      .then(([result])=>{settled=true;return result;});
    while(open.size){
      const reader=await blocker();
      await reader.query('COMMIT');
      open.delete(reader);
    }
    const update=await pending;
    check(update.status==='fulfilled' && update.value.rowCount===1,'revoke');
  }finally{
    await Promise.allSettled([...open].map(client=>client.query('ROLLBACK')));
    await pending;
    await Promise.all([second.end(),writer.end()]);
  }

  const {rows:[state]}=await db.migrator.query(`SELECT s.sequence::int,s.generation::int,
    s.last_ack::int,s.last_contact::text AS marker,e.reason
    FROM psina.adapter_streams s JOIN psina.adapter_events e USING(installation_id,sequence,generation)
    WHERE s.installation_id='load'`);
  check(state.marker===stamp.marker && state.reason==='oidc_grants' &&
    state.sequence===initial.sequence+1 && state.generation===initial.generation+1 &&
    state.last_ack===initial.sequence,'revoke_event');
  const current={sequence:state.sequence,generation:state.generation};
  await decide(db.app,alice,initial,false,current);
  await decide(db.app,bob,initial,false,current);
  await decide(db.app,bob,current,false);
  const next=await snapshot(channel);
  check(next.sequence===current.sequence && next.generation===current.generation,'reconciliation');
  await decide(db.app,bob,initial,false,next);
  await decide(db.app,bob,{...next,generation:initial.generation},false,next);
  await decide(db.app,bob,{...next,sequence:initial.sequence},false,next);
  await decide(db.app,bob,next,true);
  await decide(db.app,alice,next,false);
  const old=await channel.post('load',{...alice.body,...initial,access_token:alice.accessToken});
  check(old.status===200 && old.body.allowed===false && old.body.ttl_ms===0,'stale_mtls');
}

await guarded(async()=>{
  await withAccounts(exercise,{oidc:true,adapters:true});
  console.log(JSON.stringify({test:'T227-locks',passed:true,stabilization,role:'psina_app',
    overlappingReaders:2,blockedByBoth:true,nullRefreshed:true,expiredRefreshed:true,
    staleCursorDenied:true,revokedTokenDenied:true,unaffectedGrantPreserved:true}));
});
