// A22.5 — recovery drill on synthetic stores. The product databases contain
// local credentials: never serve these copies or put them in RUNNER_TEMP/a22.
// Only disposable, disconnected adapter copies may talk to the restored issuer.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {chmodSync,lstatSync,mkdirSync,mkdtempSync,readFileSync,realpathSync,rmSync} from 'node:fs';
import {isAbsolute,join,relative,sep} from 'node:path';
import {DatabaseSync,backup} from 'node:sqlite';
import {Adapter} from '../../examples/adapter/client.mjs';
import {restricted} from '../../scripts/operations/rehearsal.mjs';
import {privatePath} from '../../scripts/operations/operator.mjs';

const sha=data=>createHash('sha256').update(data).digest('hex');
const digest=rows=>sha(JSON.stringify(rows,(_k,v)=>typeof v==='bigint'?v.toString():v));
const one=(db,sql,...params)=>assert.ok(db.prepare(sql).get(...params),'Missing product evidence');

// The source and restored image must each independently prove the chain,
// including native authorship, installation and the local policy that was in force.
function products({store,server,sm,root,entry,source,result,record}){
  return {
    potaskuha:{
      file:store.row('PRAGMA database_list').file,
      tables:['tasks','assignments','proposals','comments','audit','psina_links','psina_pilot','psina_state'],
      check(db,site){
        const {task,project,owner}=store.f;
        one(db,`SELECT 1 FROM tasks t JOIN comments c ON c.task=t.id
          WHERE t.id=? AND t.project=? AND t.key=? AND c.author=? AND c.body='Inspect the rock.'`,
          task.id,project,task.key,owner);
        one(db,`SELECT 1 FROM psina_links JOIN psina_pilot USING(user_id)
          JOIN psina_state USING(installation) WHERE user_id=? AND subject=? AND installation=? AND mode='pilot'`,
          site.local_id,site.subject,site.installation);
      }
    },
    lode:{
      file:join(server.dir,'meta.db'),
      tables:['revision','mod_shelves_psina_receipt','psina_link','psina_pilot','psina_state'],
      check(db,site){
        one(db,`SELECT 1 FROM revision r JOIN psina_link l ON l.principal_id=r.author_id
          JOIN psina_pilot p ON p.principal_id=l.principal_id JOIN psina_state s ON s.installation=l.installation
          WHERE r.num=? AND r.author_id=? AND l.subject=? AND l.installation=? AND s.mode='pilot'
            AND r.root_tree IS NOT NULL`,source.revision,site.local_id,site.subject,site.installation);
        one(db,'SELECT 1 FROM mod_shelves_psina_receipt WHERE receipt_id=? AND shelf_id IS NULL',source.receipt);
      }
    },
    smelter:{
      file:join(sm.root,'smelter.db'),
      tables:['runs','pipelines','game_reports','channel_events','channel_heads','artifacts','psina_links','psina_state'],
      check(db,site){
        one(db,`SELECT 1 FROM channel_events e JOIN channel_heads USING(id,project,channel)
          JOIN runs r USING(run_id,attempt_id,pipeline_id) JOIN artifacts a USING(run_id,attempt_id,job_id)
          WHERE e.id=? AND e.run_id=? AND e.attempt_id=? AND e.sha256=? AND e.actor='publisher'
            AND e.project='tide' AND e.channel='qa' AND r.status='succeeded' AND r.agent_id=?
            AND a.sha256=? AND a.path='game.jsonl'`,
          entry.event,entry.run,entry.attempt,entry.sha256,record.agent_id,record.report);
        one(db,`SELECT 1 FROM psina_links JOIN psina_state USING(installation)
          WHERE local_id=? AND subject=? AND installation=? AND mode='managed'`,
          site.local_id,site.subject,site.installation);
      }
    },
    shnir:{
      file:join(root,'shnir.db'),
      tables:['events','builds','history','audit','psina_links'],
      check(db,site){
        one(db,`SELECT 1 FROM events e JOIN builds b ON b.project=e.project AND b.id=json_extract(e.payload,'$.build_id')
          WHERE e.id=? AND e.issue=? AND e.trust='trusted' AND b.id=? AND e.project='tide'
            AND json_extract(b.manifest,'$.report_sha256')=? AND json_extract(b.manifest,'$.package.sha256')=?`,
          result.event_id,result.issue,result.build_id,record.report,entry.sha256);
        one(db,"SELECT 1 FROM audit WHERE action='import_smelter' AND actor='build' AND subject=?",result.event_id);
        one(db,"SELECT 1 FROM history WHERE actor='artist' AND status='Investigating'");
        one(db,`SELECT 1 FROM psina_links WHERE actor=? AND subject=? AND installation=? AND mode='managed'`,
          site.local_id,site.subject,site.installation);
      }
    }
  };
}

function history(db,product,site){
  product.check(db,site);
  // Fixed table list only. Include duplicates, independently of SQL row order.
  return digest(product.tables.map(table=>{
    const statement=db.prepare('SELECT * FROM '+table);
    statement.setReadBigInts(true);
    return [table,statement.all().map(digest).sort()];
  }));
}

async function readonly(file,fn){
  const db=new DatabaseSync(file,{readOnly:true});
  try{
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA busy_timeout=5000; BEGIN');
    return await fn(db);
  }finally{db.close();}
}

async function image(file,dest,inspect){
  // Read history and take the online backup in one read transaction. No raw
  // copies of live databases or WAL sidecars, even for the first backup.
  const signature=await readonly(file,async db=>{
    const signature=inspect(db);
    await backup(db,dest);
    return signature;
  });
  if(process.platform!=='win32')chmodSync(dest,0o600);
  return {file:dest,signature,sha256:sha(readFileSync(dest))};
}

async function restore(saved,dest,inspect){
  assert.ok(sha(readFileSync(saved.file))===saved.sha256,'Changed product image');
  const copy=await image(saved.file,dest,inspect);
  assert.ok(copy.signature===saved.signature,'Archive history changed');
  await readonly(dest,db=>{
    const rows=db.prepare('PRAGMA integrity_check').all();
    assert.ok(rows.length===1 && rows[0].integrity_check==='ok');
    assert.equal(db.prepare('PRAGMA foreign_key_check').all().length,0);
    assert.ok(inspect(db)===saved.signature,'Restored history changed');
    assert.throws(()=>db.exec('CREATE TABLE recovery_write_denied(x)'),{errcode:8});
  });
}

function receipts(db){
  const events=db.prepare('SELECT * FROM receipts ORDER BY sequence').all();
  assert.ok(events.length>0);
  return digest(events);
}

function adapterState(db){
  const {body}=db.prepare('SELECT body FROM product WHERE id=1').get();
  return digest({body,receipts:receipts(db)});
}

function question(site,login){
  const {object_type,object_id,operation}=site.targets[0];
  return {principal_id:site.subject,local_id:site.local_id,project_id:site.project,
    object_type,object_id,operation,access_token:login.accessToken};
}

async function reconcile(file,site,login,prior){
  const actions=[];
  const request=question(site,login);
  const target=row=>row.local_project===site.local_project &&
    ['object_type','object_id','operation'].every(key=>row[key]===request[key]);
  const principal=row=>['principal_id','local_id','project_id'].every(key=>row[key]===request[key]);
  const open=()=>new Adapter({file,installation:site.installation,accepts:target,authorize:principal,
    async post(body){
      actions.push(body.action);
      // The live adapter already acknowledged the withdrawal. A parallel
      // drill may fetch the authoritative state, never acknowledge effects.
      assert.equal(body.action,'snapshot');
      return site.send(body);
    }});
  const before=await readonly(file,receipts);
  const client=open();
  let current;
  try{
    const old=client.state();
    assert.ok(old.reconcile && !old.pendingAck && old.generation===prior.generation &&
      old.sequence===prior.sequence && old.mode===prior.mode &&
      (old.mode==='managed' || old.pilot.includes(site.local_id)) &&
      old.assignments.length===1 && old.assignments.some(row=>target(row) && principal(row) &&
        row.request_id===prior.assignments[0].request_id && Date.parse(row.expires_at)>Date.now()));
    assert.equal(await client.check(request),false);
    assert.deepEqual(actions,[],'Restored rights used before reconciliation');
    current=await client.sync();
    const live=site.client.state();
    assert.ok(current.snapshot && !current.pendingAck && !current.reconcile &&
      current.sequence>old.sequence && current.generation>old.generation &&
      current.sequence===live.sequence && current.generation===live.generation &&
      current.mode===live.mode && current.assignments.length===0);
    assert.equal(await client.check(request),false);
    assert.deepEqual(actions,['snapshot']);
  }finally{client.close();}
  assert.ok(await readonly(file,receipts)===before);
  // A second process-equivalent reopen must not recover the old assignment.
  const again=open();
  try{
    const saved=again.state();
    assert.ok(saved.reconcile && saved.sequence===current.sequence &&
      saved.generation===current.generation && saved.assignments.length===0);
    assert.equal(await again.check(request),false);
    assert.deepEqual(actions,['snapshot']);
  }finally{again.close();}
}

export async function captureStores({base,identities,...lineage}){
  const sources=products(lineage);
  assert.equal(identities.length,4);
  assert.equal(new Set(identities.map(([site])=>site.kind)).size,4);
  const parent=realpathSync.native(base);
  const root=mkdtempSync(join(parent,'pilot-recovery-'));
  const close=()=>rmSync(root,{recursive:true,maxRetries:4,retryDelay:100});
  const images=[];
  try{
    const vault=restricted(root);
    privatePath(vault);
    const sourcePath=file=>{
      const path=realpathSync.native(file);
      const rel=relative(parent,path);
      assert.ok(!isAbsolute(rel) && !rel.split(sep).includes('..') &&
        lstatSync(file).isFile() && lstatSync(file).nlink===1);
      return path;
    };
    for(const [site,login] of identities){
      const {kind,peerName}=site;
      const product=sources[kind];
      assert.ok(product && /^[a-d]$/.test(peerName));
      assert.equal(await site.check(login.accessToken),true);
      const inspect=db=>history(db,product,site);
      const data=await image(sourcePath(product.file),join(vault,kind+'.db'),inspect);
      const prior=site.client.state();
      assert.ok(!prior.pendingAck && !prior.reconcile && prior.assignments.length===1);
      // Adapter.Store uses locking_mode=EXCLUSIVE. Release that lock using
      // the normal lifecycle, never force a copy past it or disable locking.
      site.stopAdapter();
      let adapter;
      try{
        const file=sourcePath(join(base,kind+'-'+peerName+'.sqlite'));
        adapter=await image(file,join(vault,kind+'.sqlite'),adapterState);
      }finally{await site.startAdapter();}
      assert.equal(await site.check(login.accessToken),true);
      images.push({site,login,prior,inspect,data,adapter});
    }
    return {close,async verify(){
      const isolated=join(vault,'isolated');
      mkdirSync(isolated,{mode:0o700});
      const verified=[];
      for(const {site,login,prior,inspect,data,adapter} of images){
        const {kind}=site;
        const file=join(isolated,kind+'.sqlite');
        await restore(data,join(isolated,kind+'.db'),inspect);
        await restore(adapter,file,adapterState);
        await reconcile(file,site,login,prior);
        verified.push(kind);
      }
      return {method:'sqlite_online_backup',products:verified,integrityChecked:verified.length*2,
        nativeHistoryAndAuthorship:verified.length,productCopiesReadOnly:true,
        priorAssignmentsDeniedBeforeSync:verified.length,priorAssignmentsDeniedAfterSync:verified.length,
        withdrawalDurableOnReopen:verified.length,receiptsPreserved:verified.length,
        liveServicesRetained:true,externalBlobsRestored:false,productServicesFromCopies:false};
    }};
  }catch(error){close();throw error;}
}
