// A15. Disposable clusters only. Never print runtime paths, IDs, secrets, or raw exception bodies.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {randomBytes,randomUUID} from 'node:crypto';
import {existsSync,mkdirSync,readFileSync,readdirSync,renameSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {Client} from 'pg';
import {withPostgres} from './lab-pg.mjs';
import {withAdapters} from './adapter-lab.mjs';
import {totp} from './account-lab.mjs';
import {createSigner} from '../examples/adapter/proof.mjs';
import {access} from './access-lab.mjs';
import {rehearse,provision,vault} from './operations/rehearsal.mjs';
import {bytes,save,sha,Refusal} from './operations/operator.mjs';
import {verifiedBackupTime,schema} from './operations/backup.mjs';
import {catalogue,restore} from './operations/recovery.mjs';
import {upgrade,rollback,compatible} from './operations/upgrade.mjs';
import {call,ownerLogin,run,supervised} from './operations/launch.mjs';

const suffix=process.platform==='win32'?'.exe':'';
const debug=resolve(process.env.CARGO_TARGET_DIR||'target','debug');
const candidate=join(debug,'psina'+suffix);
let stage='preflight';
const post=async(actor,fields)=>{
  const response=await actor.client.post('machine',fields);
  assert.equal(response.status,200);
  return response.body;
};
async function issue(sim,actor,contact,kind,scope){
  const signer=createSigner();
  const {executor_id,version,challenge}=await post(actor,{action:'register',kind,
    owner:contact.id,public_key:signer.public_key});
  const ref={executor_id,version};
  const execute=payload=>sim.send({action:'machine',proof:signer.sign({...payload,...ref})});
  assert.ok((await execute({action:'prove-key',installation:sim.installation,challenge})).ok);
  const target={...scope,installation:sim.installation,project_id:'tide',params:{revision:7}};
  const job=await post(actor,{action:'issue',...ref,targets:[target],idempotency_key:randomUUID(),confirm:true});
  const {expires_at,max_uses,revoked,...grant}=job.grants[0];
  return {grant,use:()=>execute({...grant,action:'reserve',request_id:randomUUID()})};
}
async function isolated(fresh,c,reason){
  await assert.rejects(restore(fresh.admin,c),{message:reason});
  assert(!existsSync(c.target));
  assert.equal((await fresh.admin.query('SELECT FROM psina.principals')).rowCount,0);
  const app=new Client({user:'psina_app',password:fresh.appPassword,database:'postgres',host:'127.0.0.1',port:fresh.port});
  await assert.rejects(app.connect(),{code:'28000'});
  await app.end();
}
async function recovery(){
  stage='adapter_setup';
  return withAdapters(async({db,lab,owner,product,artist,request,read,write,a,project,subject,matrix})=>{
    await request('restoretest',write,[a]);
    await a.client.sync();
    await a.client.sync();
    assert.equal((await matrix()).rights.length,1);
    const formerAccess={...a.input,...write,action:'check'};
    const initial=a.client.state();
    assert.ok((await a.send({...formerAccess,sequence:initial.sequence,generation:initial.generation})).allowed);
    const agent=await issue(a,artist,artist,'agent',write);
    const independent=await issue(a,owner,product,'service',read);
    assert.ok((await post(artist,{action:'status',grant_id:agent.grant.grant_id})).available);
    assert.ok((await post(owner,{action:'status',grant_id:independent.grant.grant_id})).available);
    const originalEpoch=(await db.admin.query('SELECT epoch FROM psina.principals WHERE id=$1',[owner.id])).rows[0].epoch;
    const generation=a.client.state().generation;
    const initialKey=(await db.admin.query("SELECT kid FROM psina.oidc_keys WHERE state='active'")).rows[0].kid;
    let stale,revocationAt;
    stage='online_base';
    const result=await rehearse(lab,{
      afterBackup:async c=>{
        stage='late_withdrawal';
        stale=bytes(c.authority);
        assert.ok(verifiedBackupTime(c)<=Date.now());
        const raw=readFileSync(join(c.archive,'base.psina'));
        for(const clear of [owner.password,initialKey,readFileSync(join(db.root,'factor-key'))])assert(!raw.includes(clear));
        const {grant_id,generation}=agent.grant;
        assert.ok((await post(artist,{action:'revoke',grant_id,generation})).revoked);
        await access(owner,'exclude',{project,subject});
        await db.admin.query("UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1",[artist.id]);
        revocationAt=Date.now();
        assert.equal((await matrix()).rights.length,0);
        stage='seal';
      },
      negative:async(fresh,c)=>{
        stage='missing_authority';
        await isolated(fresh,{...c,authority:c.authority+'.missing'},'authority_missing');
        stage='wrong_key';
        const wrong=c.keyFile+'.wrong';
        save(wrong,randomBytes(32));
        await isolated(fresh,{...c,keyFile:wrong},'authentication_failed');
        stage='damaged_base';
        const base=join(c.archive,'base.psina'),original=readFileSync(base),broken=Buffer.from(original);
        broken[broken.length-1]^=1;
        writeFileSync(base,broken);
        await isolated(fresh,c,'authentication_failed');
        writeFileSync(base,original);
        stage='gap';
        const first=join(c.archive,'journal-1.psina');
        renameSync(first,first+'.lost');
        await isolated(fresh,c,'journal_gap');
        renameSync(first+'.lost',first);
        stage='unsealed_authority';
        const head=bytes(c.authority);
        writeFileSync(c.authority,stale);
        await isolated(fresh,c,'unconfirmed_head');
        writeFileSync(c.authority,head);
        stage='adapter_approval';
        await isolated(fresh,{...c,approval:'wrong'},'product_review_required');
        stage='restore';
      },
      verify:async live=>{
        stage='post_restore';
        const sql=async(q,args)=>(await live.db.admin.query(q,args)).rows;
        assert.equal((await sql("SELECT kid FROM psina.oidc_keys WHERE state='active'"))[0].kid,initialKey);
        assert.ok(BigInt((await sql('SELECT epoch FROM psina.principals WHERE id=$1',[owner.id]))[0].epoch)>BigInt(originalEpoch));
        assert.equal((await sql('SELECT status FROM psina.principals WHERE id=$1',[artist.id]))[0].status,'blocked');
        assert.equal((await sql('SELECT FROM psina.machine_grants WHERE revoked_at IS NULL')).length,0);
        assert.equal((await owner.client.post('sessions')).status,403);
        assert.equal((await artist.client.post('sessions')).status,403);
        assert.equal((await lab.client().post('login',{login:artist.login,password:artist.password,code:artist.codes[0]})).status,403);
        const ownerId=await ownerLogin(live,{login:owner.login,password:owner.password,code:owner.codes[0]});
        assert.ok(ownerId===owner.id);
        const view=await sql('SELECT psina.access_matrix($1,$2,$3,NULL) AS data',[owner.id,project,subject]);
        assert.equal(view[0].data.rights.length,0);
        const snapshot=await a.send({action:'snapshot'});
        assert.ok(snapshot.generation>generation && snapshot.assignments.length===0);
        assert.equal((await a.send({...formerAccess,sequence:snapshot.sequence,generation:snapshot.generation})).allowed,false);
        for(const job of [agent,independent])assert.equal((await job.use()).ok,false);
      }
    });
    assert.ok(result.rpoMs<=86400000 && result.rtoMs<=3600000);
    assert.ok(result.backupAt<=revocationAt && revocationAt<=result.confirmedAt);
    return {...result,revocationAt,syntheticAgentGrant:agent.grant.grant_id,syntheticServiceGrant:independent.grant.grant_id,
      missingAuthorityIsolated:true,wrongKeyIsolated:true,corruptionIsolated:true,
      gapIsolated:true,unsealedIsolated:true,changedProductIsolated:true,priorLoginDenied:true,
      blockedAccountDenied:true,sameOwner:true,sameSigningKey:true,oldTokenDenied:true,
      revokedAgentDenied:true,serviceDenied:true,rights:0,previousEpochRejected:true};
  });
}
function release(binary,history){
  return {binary,history,sha256:sha(readFileSync(binary))};
}
async function interruptMigration(db){
  for(let n=0;n<200;n++){
    const {rows}=await db.query("SELECT pid FROM pg_stat_activity WHERE usename='psina_migrator' AND wait_event='PgSleep'");
    if(rows.length){
      assert.ok((await db.query('SELECT pg_terminate_backend($1,5000) AS stopped',[rows[0].pid])).rows[0].stopped);
      return;
    }
    await delay(50);
  }
  throw Error('migration_not_started');
}
async function updates(){
  stage='prior_cluster';
  const history=readdirSync('migrations').filter(s=>/^\d{3}_.+\.sql$/.test(s)).sort()
    .map(name=>sha(readFileSync(join('migrations',name),'utf8').replaceAll('\r\n','\n')));
  const prior=release(resolve(process.env.PSINA_PRIOR),history.slice(0,34));
  const next=release(candidate,history);
  assert.ok(next.history.length>34 && next.sha256!==prior.sha256);
  return withPostgres(async blue=>{
    const {migration,runtime}=await provision(blue,prior.binary);
    const tls=join(blue.root,'tls'),server=join(blue.root,'server.json'),factors=join(blue.root,'factor-key');
    runCert(join(debug,'examples','lab-cert'+suffix),tls);
    save(factors,randomBytes(32));
    save(server,JSON.stringify({database:{name:'postgres',port:blue.port,password_file:runtime},
      listen:'127.0.0.1:0',server_name:'localhost',certificate_file:join(tls,'cert.pem'),
      private_key_file:join(tls,'key.pem'),ca_file:join(tls,'ca.pem'),factor_key_file:factors}));
    const login='owner',password=randomBytes(32).toString('base64url');
    const ticket={login,studio:'tide',token:run(prior.binary,['bootstrap',migration,'tide',login]).token};
    const codes=await supervised(prior.binary,server,async({base,origin,ca})=>{
      const setup=await call(base,ca,'/auth/setup',ticket,null,null,origin);
      const {seed,challenge}=setup.body;
      const activated=await call(base,ca,'/auth/activate',{...ticket,challenge,code:totp(seed),password},null,null,origin);
      assert.equal(activated.status,200);
      return activated.body.codes;
    });
    const ownerId=(await blue.admin.query('SELECT principal_id FROM psina.local_accounts')).rows[0].principal_id;
    const {approval}=await catalogue(blue.admin);
    const reports=[];
    for(const mode of ['binary','migration','success']){
      stage='upgrade_'+mode;
      await withPostgres(green=>vault(async(location,root)=>{
        const target=await provision(green,prior.binary);
        const c={...location,...target,server,approval,ownerId,prior,candidate:next,
          slot:join(root,'new'),proof:join(root,'owner'),active:join(root,'active.json')};
        mkdirSync(c.slot,{mode:0o700});
        save(c.proof,JSON.stringify({login,password,code:codes.shift()}));
        if(mode==='success'){
          const result=await upgrade(blue.admin,green.admin,c);
          assert.equal(result.schema,history.length);
          await assert.rejects(compatible(green.admin,prior,approval),{message:'incompatible_schema'});
          await assert.rejects(rollback(blue.admin,c),{message:'unconfirmed_head'});
          assert.ok(JSON.parse(bytes(c.active)).release.sha256===next.sha256);
          reports.push({mode,...result,downgradeDenied:true});
          return;
        }
        if(mode==='binary'){
          await assert.rejects(upgrade(blue.admin,green.admin,c,{afterFirstWrite:()=>{throw Error('interrupted')}}),
            {message:'interrupted'});
          assert.ok(existsSync(join(c.slot,'psina'+suffix+'.partial')));
        }else{
          // Hold a real DDL command inside the Rust migration transaction, then
          // sever its backend. There must be no partial migration ledger after 034.
          await green.admin.query(`CREATE FUNCTION public.pause_ddl() RETURNS event_trigger
            LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(30); END $$;
            CREATE EVENT TRIGGER break_migration ON ddl_command_end WHEN TAG IN ('CREATE FUNCTION')
            EXECUTE FUNCTION public.pause_ddl()`);
          await assert.rejects(upgrade(blue.admin,green.admin,c,{afterStart:()=>interruptMigration(green.admin)}),
            {message:'migration_failed'});
          assert.equal((await green.admin.query("SELECT to_regclass('psina.rotation_history') AS id")).rows[0].id,null);
        }
        assert.equal((await schema(green.admin)).length,34);
        assert.equal((await schema(blue.admin)).length,34);
        stage='rollback_'+mode;
        const result=await rollback(blue.admin,c);
        assert.ok(result.login && result.sha256===prior.sha256 && JSON.parse(bytes(c.active)).server===server);
        reports.push({mode,...result,dataCompared:true,rollback:true});
      }));
    }
    return {priorRevision:'65118f2',trials:reports};
  });
}
function runCert(binary,tls){
  assert.equal(spawnSync(binary,[tls],{stdio:'ignore',windowsHide:true,timeout:30000}).status,0);
}
try{
  assert.ok(process.env.RUNNER_TEMP && process.env.PSINA_PRIOR);
  const report={os:process.platform,recovery:await recovery(),upgrade:await updates()};
  save(join(process.env.RUNNER_TEMP,'recovery.json'),JSON.stringify(report));
  console.log(JSON.stringify(report));
}catch(e){
  console.error(JSON.stringify({stage,code:e instanceof Refusal?e.message:/^[A-Z_0-9]{4,30}$/.test(e.code||'')?e.code:'operation_failed',
    line:e.stack?.match(/(test-ops-recovery|backup|recovery|operator|launch|upgrade|rehearsal)\.mjs:\d+/)?.[0]}));
  process.exitCode=1;
}
