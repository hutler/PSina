// Real M15 images and restored servers. The local witness is always required.
// The cross-runner rehearsal adds a second gate before each transfer.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,readFileSync,renameSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {fileURLToPath} from 'node:url';
import {withPostgres} from '../../lab-pg.mjs';
import {exchange,withAccounts} from '../../account-lab.mjs';
import {enroll} from '../../external-setup.mjs';
import {bytes,save,sha} from '../../operations/operator.mjs';
import {locked,record} from '../../operations/backup.mjs';
import {catalogue,restore} from '../../operations/recovery.mjs';
import {run,supervised} from '../../operations/launch.mjs';
import {disconnect,provision,restricted,vault} from '../../operations/rehearsal.mjs';
import {createClient} from '../../../examples/oidc/client.mjs';

const worker=fileURLToPath(new URL('./witness.mjs',import.meta.url));
const file=(c,n)=>join(c.archive,n?'journal-'+n+'.psina':'base.psina');
const cluster=async db=>sha((await db.query('SELECT system_identifier::text AS id FROM pg_control_system()')).rows[0].id);

// M15 authenticates the ciphertext chain first. Only the operator reads it.
// Bind each decision to its exact authority envelope and last two ciphertexts.
async function checkpoint(c){
  return locked(c,async({read,k})=>{
    const {h,image}=read(),seq=h.seq;
    const previous=seq?sha(bytes(file(c,seq-1),512*1024**2)):null;
    assert.equal(h.last,sha(bytes(file(c,seq),512*1024**2)));
    return {chain:sha(h.id),source:sha(image.source),seq,previous,at:h.at,status:h.status,
      key:sha(k),last:h.last,authority:sha(bytes(c.authority))};
  });
}

function holder(dir,scope,remote){
  const acceptedRows=[];
  const database=join(dir,'custody.sqlite');
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>/^(SystemRoot|windir)$/i.test(k)));
  let tip=null,count=0,processes=0;
  function send(action,head=null,target=null){
    const row={action,scope,previous:tip,head,target};
    processes++;
    return new Promise((ok,fail)=>{
      const p=spawn(process.execPath,['--permission','--allow-fs-read='+dir,
        '--allow-fs-write='+dir,'--allow-fs-read='+worker,worker],
        {cwd:dir,env,stdio:['pipe','pipe','ignore'],windowsHide:true,timeout:30000});
      let output='';
      p.on('error',fail);
      p.stdin.on('error',fail);
      p.stdout.setEncoding('utf8').on('data',v=>output+=v);
      p.once('close',code=>{
        try{
          const reply=JSON.parse(output);
          assert.equal(code,reply.ok?0:1);
          if(reply.ok && action!=='audit'){
            assert.equal(reply.tip,sha(JSON.stringify(row)));
            if(remote)acceptedRows.push(row);
          }
          ok(reply);
        }catch(e){fail(e);}
      });
      p.stdin.end(JSON.stringify(row));
    });
  }
  async function audit(){
    assert.deepEqual(await send('audit'),{ok:true,n:count,tip});
  }
  function accepted(reply){
    if(!reply.ok)throw Object.assign(Error('custody rejected'),{code:'WITNESS_'+reply.reason.toUpperCase()});
    assert.equal(reply.n,count+1);
    tip=reply.tip;
    count=reply.n;
  }
  async function write(action,head,target){
    accepted(await send(action,head,target));
    if(remote && action==='complete' && count===10)await remote(acceptedRows);
  }
  async function refuse(reason,...args){
    assert.deepEqual(await send(...args),{ok:false,reason});
  }
  async function claim(head,target){
    const replies=await Promise.all([send('claim',head,target),send('claim',head,target)]);
    const winners=replies.filter(r=>r.ok);
    assert.equal(winners.length,1);
    accepted(winners[0]);
    assert.deepEqual(replies.filter(r=>!r.ok),[{ok:false,reason:'stale_receipt'}]);
    await refuse('not_releasable','claim',head,target);
    if(remote)await remote(acceptedRows);
  }
  // With the custodian stopped, simulate an unavailable, corrupt and
  // internally consistent but older ledger. No automatic re-enrollment.
  async function damaged(earlier){
    const saved=database+'.quiescent';
    renameSync(database,saved);
    try{
      await refuse('unavailable','audit');
      writeFileSync(database,randomBytes(1024),{flag:'wx',mode:0o600});
      await refuse('unavailable','audit');
      writeFileSync(database,earlier);
      await refuse('stale_receipt','audit');
    }finally{
      rmSync(database,{force:true});
      renameSync(saved,database);
    }
    await audit();
  }
  return {write,claim,refuse,audit,damaged,snapshot:()=>readFileSync(database),
    report:()=>({processes,entries:count})};
}

async function damagedImage(c){
  const path=file(c,1),original=bytes(path,512*1024**2);
  renameSync(path,path+'.missing');
  try{await assert.rejects(checkpoint(c),{message:'journal_gap'});}
  finally{renameSync(path+'.missing',path);}
  const corrupt=Buffer.from(original);
  corrupt[corrupt.length-1]^=1;
  save(path,corrupt,true);
  try{await assert.rejects(checkpoint(c),{message:'authentication_failed'});}
  finally{save(path,original,true);}
}

async function restoreOnce(witness,c,fresh,lab,started){
  const target={...c,...await provision(fresh,lab.service)};
  const destination=await cluster(fresh.admin);
  const sealed=await checkpoint(target);
  await witness.refuse('wrong_target','claim',sealed,sealed.source);
  await witness.claim(sealed,destination);
  // Private, quiescent staging only. Revalidate after the durable claim.
  // On ambiguity keep the claim spent and do not start a listener.
  assert.deepEqual(await checkpoint(target),sealed);
  const result=await restore(fresh.admin,target);
  assert.ok(result.sameData && result.oldGrantsRevoked && result.rpoMs>=0 && result.rpoMs<=86400000);
  await witness.write('complete',await checkpoint(target),destination);
  await witness.audit();
  const elapsed=()=>{
    const rtoMs=Date.now()-started;
    assert.ok(rtoMs>=0 && rtoMs<=3600000);
    return {rpoMs:result.rpoMs,rtoMs,restoreMs:result.restoreMs};
  };
  return {server:result.server,migration:target.migration,elapsed};
}

async function enter(lab,person,n){
  const session=lab.client(person.login);
  assert.equal((await session.post('login',{login:person.login,password:person.password,code:person.codes[n]})).status,200);
  assert.equal((await session.post('sessions')).status,200);
  return session;
}
async function issue(lab,rp,person,session,kid){
  const start=await rp.start();
  const response=await exchange(start.url,lab.ca,'GET',{Cookie:session.cookie});
  assert.ok([302,303].includes(response.status));
  const result=await rp.finish(start,response.headers.location);
  // finish() has verified the signed ID token against the fresh issuer JWKS.
  assert.equal(JSON.parse(Buffer.from(result.idToken.split('.')[0],'base64url')).kid,kid);
  assert.ok(result.claims.sub===person.id && (await rp.userinfo(result.accessToken)).sub===person.id);
  return result.accessToken;
}

async function rotateIssuer(lab,first,old){
  const directory=JSON.parse(bytes(first.server)).oidc_key_dir;
  const rotate=(...args)=>run(lab.service,['oidc-key',first.migration,directory,...args]).kid;
  const next=rotate('stage');
  assert.ok(next && next!==old);
  await delay(5200);
  assert.equal(rotate('activate',next),next);
  assert.equal(rotate('revoke',old),old);
  return next;
}

async function roundtrip(lab,a,b,w,step){
  step('custody_seed');
  const owner=await enroll(lab,null,'owner');
  const person=await enroll(lab,owner,'member');
  const old=lab.key('init').kid;
  const {client_id:clientId}=lab.command('oidc-client','native','http://127.0.0.1/callback');
  const rp=await createClient({issuer:lab.base,ca:lab.ca,clientId,redirectUri:'http://127.0.0.1:12345/callback'});
  const initialToken=await issue(lab,rp,person,person.client,old);
  a.server=join(lab.db.root,'server.json');
  await record(lab.db.admin,a);
  const base=await checkpoint(a);
  const initialHead=bytes(a.authority);
  step('custody_enroll');
  await w.write('enroll',base);
  const earlier=w.snapshot();
  await record(lab.db.admin,a,'checkpoint');
  const middle=await checkpoint(a);
  const firstStop=Date.now();
  await lab.shutdown();
  await disconnect(lab.db);
  a.approval=(await catalogue(lab.db.admin)).approval;
  await record(lab.db.admin,a,'seal');
  const sealed=await checkpoint(a),oldAuthority=bytes(a.authority);
  step('custody_gap');
  await w.refuse('non_contiguous','advance',sealed);
  await w.write('advance',middle);
  await w.refuse('non_contiguous','advance',base);
  // Produce another authentic M15 branch from the very same base. Both
  // seals are sequence 2. Only one extends the recorded checkpoint.
  await vault(async scratch=>{
    const fork={...scratch,keyFile:a.keyFile,server:a.server};
    save(file(fork,0),bytes(file(a,0),512*1024**2));
    save(fork.authority,initialHead);
    await record(lab.db.admin,fork,'checkpoint');
    await record(lab.db.admin,fork,'seal');
    const divergent=await checkpoint(fork);
    assert.ok(divergent.chain===sealed.chain && divergent.seq===sealed.seq &&
      divergent.at>=middle.at && divergent.previous!==middle.last);
    await w.refuse('non_contiguous','advance',divergent);
  });
  await w.write('advance',sealed);
  await w.damaged(earlier);

  return withPostgres(async blue=>{
    step('custody_first_restore');
    const first=await restoreOnce(w,a,blue,lab,firstStop);
    // M15 alone validates this matching, old sealed archive and control
    // file. Custody decisions still reject it, including after key rotation.
    const replay=async(reason,target)=>{
      const consumed=bytes(a.authority);
      save(a.authority,oldAuthority,true);
      try{
        const authentic=await checkpoint(a);
        assert.deepEqual(authentic,sealed);
        await w.refuse(reason,'claim',authentic,target);
      }finally{save(a.authority,consumed,true);}
    };
    await replay('not_releasable',await cluster(blue.admin));
    let firstTiming,secondStop,next,ownerSession,ownerToken;
    await supervised(lab.service,first.server,async live=>{
      assert.equal(live.base,lab.base);
      assert.equal((await person.client.post('sessions')).status,403);
      await assert.rejects(rp.userinfo(initialToken));
      const active=await enter(lab,person,0);
      const oldToken=await issue(lab,rp,person,active,old);
      ownerSession=await enter(lab,owner,0);
      firstTiming=first.elapsed();
      step('custody_rotate_backup');
      b.server=first.server;
      // Negative uses a real new image encrypted with the retired key.
      await vault(async scratch=>{
        const reuse={...scratch,keyFile:a.keyFile,server:first.server};
        await record(blue.admin,reuse);
        await w.refuse('reuse','rotate',await checkpoint(reuse));
      });
      await record(blue.admin,b);
      const nextBase=await checkpoint(b);
      assert.notEqual(nextBase.key,base.key);
      await w.write('rotate',nextBase);
      step('custody_rotate_oidc');
      next=await rotateIssuer(lab,first,old);
      await assert.rejects(rp.userinfo(oldToken));
      assert.equal((await active.post('sessions')).status,403);
      ownerToken=await issue(lab,rp,owner,ownerSession,next);
      // Source-only administrative fixture as in A15. Never modify a
      // replacement after restoring the blocked state.
      const blocked=await blue.admin.query(
        "UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1 AND status='active'",[person.id]);
      assert.equal(blocked.rowCount,1);
      await record(blue.admin,b,'checkpoint');
      await w.write('advance',await checkpoint(b));
      secondStop=Date.now();
    });
    step('custody_second_seal');
    b.approval=(await catalogue(blue.admin)).approval;
    await record(blue.admin,b,'seal');
    await w.write('advance',await checkpoint(b));
    await damagedImage(b);
    return withPostgres(async green=>{
      step('custody_stale_pair');
      await replay('wrong_chain',await cluster(green.admin));
      step('custody_second_restore');
      const final=await restoreOnce(w,b,green,lab,secondStop);
      await supervised(lab.service,final.server,async live=>{
        step('custody_live_checks');
        assert.equal(live.base,lab.base);
        const {rows}=await green.admin.query('SELECT kid,state FROM psina.oidc_keys ORDER BY state');
        assert.deepEqual(rows,[{kid:next,state:'active'},{kid:old,state:'revoked'}]);
        await assert.rejects(rp.userinfo(ownerToken));
        assert.equal((await ownerSession.post('sessions')).status,403);
        assert.equal((await lab.client().post('login',{login:person.login,password:person.password,
          code:person.codes[1]})).status,403);
        const recovered=await enter(lab,owner,1);
        await issue(lab,rp,owner,recovered,next);
      });
      const secondTiming=final.elapsed();
      await w.audit();
      const meta=w.report();
      assert.equal(meta.entries,10);
      return {...meta,rounds:[firstTiming,secondTiming],singleWinnerRaces:2,
        consumedPairRejected:true,retiredPairRejected:true,checkpointSkipRejected:true,sequenceReplayRejected:true,
        authenticatedForkRejected:true,sourceTargetRejected:true,
        damagedArchiveRejected:true,missingJournalRejected:true,missingWitnessRejected:true,
        damagedWitnessRejected:true,olderWitnessRejected:true,archiveKeyReuseDenied:true,
        archiveKeyRotated:true,issuerKeyRotated:true,revokedKeyPreserved:true,blockedLoginDenied:true,
        previousSessionsDenied:true,previousTokensDenied:true,renewedOwnerVerified:true};
    });
  });
}

export async function exerciseCustody(binarySha256,step,remote){
  const dir=restricted(mkdtempSync(join(tmpdir(),'psina-custodian-')));
  try{
    const w=holder(dir,sha(binarySha256+randomBytes(32).toString('hex')),remote);
    return await withAccounts(lab=>vault(a=>vault(b=>roundtrip(lab,a,b,w,step))),
      {stablePorts:true,oidc:true});
  }finally{rmSync(dir,{recursive:true,force:true,maxRetries:5,retryDelay:200});}
}
