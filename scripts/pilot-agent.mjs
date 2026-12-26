// A12: exercise the installed products, including their own local authorization
// and receipt stores. Only response delivery is interrupted by the test.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {scope} from '../adapters/lode/work.mjs';
import {parameters,worker} from '../adapters/potask/lease.mjs';
import {createSigner} from '../examples/adapter/proof.mjs';
import {adjacent,target} from './lode-depot.mjs';

function localRead(server,lode,seen) {
  const db=new DatabaseSync(join(server.dir,'meta.db'),{readOnly:true});
  try {
    const link=db.prepare(`SELECT l.principal_id, a.id AS agent FROM psina_link l
      JOIN principal a ON a.owner_id=l.principal_id AND a.kind='agent' AND a.name='bot'
      WHERE l.installation=? AND l.subject=?`).get(lode.installation,lode.subject);
    assert.equal(String(link.principal_id),lode.local_id);
    const receipts=db.prepare(`SELECT receipt_id,shelf_id FROM mod_shelves_psina_receipt
      WHERE request_id=? AND decision_id=?`).all(seen.request_id,seen.decision_id);
    assert.equal(receipts.length,1);
    assert.equal(receipts[0].receipt_id,seen.receipt_id);
    assert.equal(receipts[0].shelf_id,null);
    return link.agent;
  } finally {db.close();}
}

function localWrite(row,f,potask,plan,grant,decision,receipt) {
  const assignment=plan.assignment_id;
  const lease=row(`SELECT t.local_generation,t.generation,t.proposal_id,t.agent,p.user_id,p.subject
    FROM psina_leases t JOIN users u ON u.id=t.agent JOIN psina_links p ON p.user_id=u.owner_id
    WHERE t.project=? AND t.task=? AND t.assignment=? AND t.grant_id=? AND p.installation=?
      AND t.request_id=? AND t.decision_id=?`,f.project,f.task.id,assignment,grant.grant_id,
    potask.installation,decision.request_id,decision.decision_id);
  assert.equal(lease.user_id,f.owner);
  assert.equal(lease.subject,potask.subject);
  assert.equal(lease.agent,f.agent);
  assert.equal(lease.generation,grant.generation);
  assert.equal(lease.proposal_id,receipt?.proposal_id??null);
  const count=action=>row(`SELECT count(*) n FROM audit WHERE project=? AND task=?
    AND actor=? AND request_id=? AND action=?`,f.project,f.task.id,f.agent,decision.request_id,action).n;
  assert.equal(count('assignment.claim'),1);
  assert.equal(count('assignment.revoke'),1); // also fences a lost response before reconciliation
  assert.equal(count('assignment.submit'),receipt?1:0);
  assert.equal(count('proposal.create'),receipt?1:0);
  assert.equal(row('SELECT count(*) n FROM proposals WHERE assignment=?',assignment).n,receipt?1:0);
  if(receipt) {
    assert.equal(lease.local_generation,receipt.lease_generation);
    assert.equal(receipt.proposal_id,decision.receipt_id);
    const stored=row(`SELECT agent,decision,decided_by,comment FROM proposals
      WHERE id=? AND assignment=? AND expected_revision=? AND body=? AND hypothesis=? AND superseded=0`,
      receipt.proposal_id,assignment,plan.revision,plan.body,plan.hypothesis);
    assert.deepEqual({...stored},{agent:f.agent,decision:null,decided_by:null,comment:null});
  }
  return lease.local_generation;
}

// Match both real receipts to the same owner's consent and executor. Result
// delivery can happen twice but must create just one terminal audit event.
async function audit(db,command,job_id,grants,owner,executor_id,negative) {
  const {rows}=await db.query(`SELECT grant_id,actor_id,owner_id,issuer_id,executor_id,installation_id,
    project_id,operation,object_id,request_id,decision_id,outcome,generation::text
    FROM psina.machine_audit WHERE job_id=$1`,[job_id]);
  assert.equal(new Set(rows.map(r=>r.grant_id)).size,2);
  const decisions=[];
  for(const grant of grants) {
    const {grant_id,generation}=grant;
    const cancelled=negative && grant.operation==='task.propose';
    const events=rows.filter(r=>r.grant_id===grant_id);
    assert.ok(events.every(r=>r.owner_id===owner && r.issuer_id===owner && r.executor_id===executor_id &&
      r.installation_id===grant.installation && r.operation===grant.operation &&
      r.project_id===grant.project_id && r.object_id===grant.object_id));
    const status=await command('status',{grant_id});
    assert.equal(status.job_id,job_id);
    assert.equal(status.uses,1);
    assert.equal(status.decisions.length,1);
    const [d]=status.decisions;
    assert.equal(d.outcome,cancelled?'cancelled':'completed');
    const exactly=outcome=>{
      const found=events.filter(e=>e.outcome===outcome);
      assert.equal(found.length,1,outcome);
      assert.equal(found[0].generation,String(generation));
      return found[0];
    };
    assert.equal(exactly('issued').actor_id,owner);
    for(const action of ['reserved',...(cancelled?[]:['continued']),d.outcome]) {
      const event=exactly(action);
      assert.equal(event.request_id,d.request_id);
      assert.equal(event.decision_id,d.decision_id);
      if(action!==d.outcome) assert.equal(event.actor_id,executor_id);
    }
    if(cancelled) {
      assert.ok(status.revoked && status.generation>generation);
      assert.ok(events.some(e=>e.outcome==='denied' && e.request_id===d.request_id));
      assert.ok(!events.some(e=>['continued','completed'].includes(e.outcome)));
    }
    decisions.push({grant_id,generation,...d});
  }
  return decisions;
}

export async function investigate({lab,artist,lode,potask,server,f,call,job,row,withdraw,restore}) {
  assert.equal(lode.subject,artist.id);
  assert.equal(potask.subject,artist.id);
  assert.equal(potask.project,lode.project);
  assert.equal(potask.local_id,f.owner);
  assert.equal(lode.installation,server.installation);
  const command=async(action,body)=>{
    const result=await artist.client.post('machine',{action,...body});
    assert.equal(result.status,200,'machine '+action);
    return result.body;
  };
  const signer=createSigner();
  const {executor_id,version,challenge}=await command('register',{
    kind:'agent',owner:artist.id,public_key:signer.public_key});
  const ref={executor_id,version};
  const proof=signer.sign({...ref,action:'prove-key',installation:lode.installation,challenge});
  assert.equal((await lode.send({action:'machine',proof})).ok,true);
  const reader=scope({adapter:server.adapter,installation:lode.installation,project:lode.project,
    send:lode.send,objects:new Map([['rev2',target]]),
    executors:new Map([[executor_id,{owner:artist.id,name:'bot'}]])});
  function signed(grant) {
    const {grant_id,generation,installation,project_id,object_type,object_id,operation,params}=grant;
    const payload={...ref,grant_id,generation,installation,project_id,object_type,object_id,operation,
      params,request_id:randomUUID()};
    return {proof:signer.sign({...payload,action:'reserve'}),
      continuation:signer.sign({...payload,action:'continue'})};
  }
  let retryRevoked;
  async function run(assignment_id,negative) {
    assert.equal(job(assignment_id).status,'queued');
    // Consent pins an exact digest ahead of time. Only the matching bytes from
    // the pinned revision can produce this proposal. Nothing calls a model.
    const build=label=>({assignment_id,revision:f.task.revision,
      body:`Check the ${label} asset in ${target.path} at revision ${target.revision}.`,
      hypothesis:`The file is marked ${label}. Verify its material before publishing.`});
    const targets=[
      {installation:lode.installation,project_id:lode.project,object_type:'revision',object_id:'rev2',
        operation:'revision.read',params:{revision:target.revision}},
      {installation:potask.installation,project_id:potask.project,object_type:'task',object_id:f.task.id,
        operation:'task.propose',params:parameters(build('Environment'))},
    ];
    const consent={...ref,targets:targets.map(t=>({...t,seconds:900,max_uses:1})),
      confirm:true,idempotency_key:randomUUID()};
    const issued=await command('issue',consent);
    assert.deepEqual(await command('issue',consent),issued);
    const {job_id,grants}=issued;
    assert.equal(grants.length,2);
    const [read,write]=grants;
    assert.notEqual(read.grant_id,write.grant_id);
    const request={...signed(read),operation:'revision.read',selection:target};
    await assert.rejects(reader.run({...request,selection:adjacent}));
    const seen=await reader.run(request);
    assert.equal(seen.path,target.path);
    assert.equal(seen.revision,target.revision);
    assert.ok(!seen.duplicate && seen.object_id);
    const bytes=Buffer.from(seen.prefix_base64,'base64');
    assert.equal(bytes.length,seen.size);
    assert.ok(bytes.equals(Buffer.from('Environment\n')));
    const proposal=build(bytes.toString().trim());
    assert.deepEqual(parameters(proposal),write.params);
    const bot=localRead(server,lode,seen);
    const recovered=await reader.reconcile(seen);
    assert.ok(recovered.receiptOnly && recovered.receipt_id===seen.receipt_id && !recovered.prefix_base64);

    let submitted,receipt,elapsed,started;
    const reports=[];
    const writer=worker({site:potask,team_id:f.team,task_id:f.task.id,agent:f.agent,executor_id,
      async call(op,input) {
        const result=await call(op,input);
        if(op==='task.propose') {
          submitted=input;
          throw Error('Simulate lost response after local commit');
        }
        return result;
      },
      async send(body) {
        const response=await potask.send(body);
        if(body.action==='machine-result') {
          reports.push({...body});
          if(!negative && reports.length===1) throw Error('Simulate lost result acknowledgement');
        }
        return response;
      }
    });
    const input={...signed(write),proposal,async prepare(lease) {
      assert.equal(job(assignment_id).status,'running');
      assert.equal(job(assignment_id).generation,lease.lease_generation);
      if(negative) {
        started=performance.now();
        if(withdraw) await withdraw();
        else await command('revoke',{grant_id:write.grant_id,generation:write.generation});
      }
    }};
    await assert.rejects(writer.run({...input,proposal:{...proposal,body:'different'}}),{code:'denied'});
    if(negative) {
      await assert.rejects(writer.run(input),{code:'denied'});
      elapsed=Math.ceil(performance.now()-started);
      assert.ok(elapsed<=5000,'Revocation must stop the worker within five seconds');
      assert.equal(job(assignment_id).status,'queued');
      assert.equal(reports.length,1);
      assert.equal(reports[0].outcome,'cancelled');
      if(withdraw) await restore();
      retryRevoked=async()=>{
        await assert.rejects(writer.run(input),{code:'denied'});
        assert.ok(!submitted);
        assert.equal(row('SELECT count(*) n FROM proposals WHERE assignment=?',assignment_id).n,0);
      };
      await retryRevoked();
    } else {
      receipt=await writer.run(input);
      assert.ok(submitted && receipt.status==='pending');
      assert.equal(reports.length,2);
      assert.deepEqual(reports[1],reports[0]);
      const retry={...submitted,expires_at_ms:Date.now()+4900};
      assert.deepEqual(await call('task.propose',retry),receipt);
      await assert.rejects(call('task.propose',{...retry,body:'different'}));
      await assert.rejects(call('proposal.decide',{...retry,proposal_id:receipt.proposal_id,
        decision:'accept'}),{code:'forbidden'});
      await assert.rejects(writer.run(input),{code:'denied'});
    }
    const [a,b]=await audit(lab.db.migrator,command,job_id,grants,artist.id,executor_id,negative);
    for(const k of ['request_id','decision_id','receipt_id']) {
      assert.equal(a[k],seen[k]);
      assert.equal(b[k],reports[0][k]);
    }
    const generation=localWrite(row,f,potask,proposal,write,b,receipt);
    return {job_id,lode:{...a,agent:bot,principal:lode.local_id},
      potask:{...b,agent:f.agent,principal:f.owner,assignment_id,local_generation:generation,
        proposals:receipt?1:0,deliveryAttempts:reports.length,stop_ms:elapsed}};
  }

  const comments=()=>row('SELECT count(*) n FROM comments WHERE task=?',f.task.id).n;
  const before=comments();
  const positive=await run(f.jobs[0],false);
  const negative=await run(f.jobs[1],true);
  assert.notEqual(positive.job_id,negative.job_id);
  assert.equal(comments(),before);
  const evidence={owner:artist.id,executor_id,positive,negative};
  console.log(JSON.stringify({T123:evidence}));
  return {evidence,retryRevoked};
}
