import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {check} from './bridge.mjs';

// PSina signs the exact assignment and revision, with only a digest of the
// proposed text. The local executor cannot change the approved payload.
export function parameters({assignment_id,revision,body,hypothesis}) {
  check(typeof assignment_id==='string' && assignment_id && Number.isSafeInteger(revision) && revision>0);
  check([body,hypothesis].every(s=>typeof s==='string' && s.trim() && Buffer.byteLength(s)<=16384));
  return {assignment_id,revision,digest:createHash('sha256')
    .update(JSON.stringify([body,hypothesis])).digest('hex')};
}

// Trusted map from an installation's executor and subject to one local agent.
// The application supplies this from operator-reviewed configuration.
export function worker({site,call,team_id,task_id,executor_id,agent,send=site.send}) {
  const {installation,local_id,subject,project,local_project}=site;
  const valid=(d,start)=>{
    const end=start+d.ttl_ms;
    check(Number.isInteger(d.ttl_ms) && d.ttl_ms>0 && d.ttl_ms<=5000 && Date.now()>=start && Date.now()<end);
    return end;
  };
  async function report(ref,outcome,receipt_id) {
    const message={action:'machine-result',request_id:ref.request_id,decision_id:ref.decision_id,outcome,receipt_id};
    check((await send(message)).ok===true);
  }
  async function receipt(ref) {
    const r=await call('proposal.receipt',{...ref,expires_at_ms:Date.now()+5000});
    check(r.assignment_id===ref.assignment_id && r.proposal_id);
    return r;
  }
  async function completed(ref,result) {
    try { await report(ref,'completed',result.proposal_id); }
    catch {
      try { await report(ref,'completed',result.proposal_id); }
      catch {throw Object.assign(Error('POTaskUHA delivery pending'),{ref});}
    }
    return result;
  }
  async function run({proof,continuation,proposal,prepare}) {
    const input=structuredClone(proof),next=structuredClone(continuation);
    const plan=structuredClone(proposal),params=parameters(plan);
    const payload=JSON.parse(Buffer.from(input.payload,'base64url'));
    check(payload.executor_id===executor_id && payload.action==='reserve' && payload.installation===installation &&
      payload.project_id===project && payload.operation==='task.propose' && payload.object_type==='task' &&
      payload.object_id===task_id && same(payload.params,params));
    const start=Date.now();
    const d=await send({action:'machine',proof:input});
    check(d.ok===true && d.kind==='agent' && d.owner_id===subject && d.generation===payload.generation &&
      d.decision_id && same(payload,d.payload));
    const ref={installation,local_id,subject,project_id:local_project,team_id,task_id,executor_id,agent,
      request_id:payload.request_id,decision_id:d.decision_id,grant_id:payload.grant_id,
      generation:d.generation,assignment_id:params.assignment_id};
    let result;
    try {
      const expires_at_ms=valid(d,start);
      const lease=await call('assignment.claim',{...ref,expires_at_ms});
      check(lease.assignment_id===params.assignment_id && lease.expected_revision===params.revision);
      if(prepare) await prepare({...lease},AbortSignal.timeout(Math.max(0,expires_at_ms-Date.now())));
      const began=Date.now();
      check(began>=start && began<expires_at_ms);
      const live=await send({action:'machine',proof:next});
      check(live.ok===true && same(live.payload,{...payload,action:'continue'}) &&
        ['decision_id','owner_id','job_id','kind','generation'].every(k=>live[k]===d[k]));
      result=await call('task.propose',{...ref,...lease,expires_at_ms:valid(live,began),
        body:plan.body,hypothesis:plan.hypothesis});
    } catch (error) {
      // The write may already have committed. Fence any in-flight use first,
      // then inspect the receipt in a later transaction. A lost connection
      // is never proof of cancellation.
      try {
        await call('assignment.revoke',{...ref,expires_at_ms:Date.now()+5000});
        try { result=await receipt(ref); }
        catch (e) {
          if(e.code!=='not_found') throw e;
          await report(ref,'cancelled',ref.decision_id);
        }
      } catch {
        throw Object.assign(Error('POTaskUHA reconciliation pending'),{ref});
      }
      if(!result) throw error;
    }
    return completed(ref,result);
  }
  // Internal recovery only. No caller-supplied identity or operation fields.
  async function reconcile(ref) {
    check(ref.executor_id===executor_id && ref.installation===installation && ref.local_id===local_id &&
      ref.subject===subject && ref.project_id===local_project && ref.team_id===team_id &&
      ref.task_id===task_id && ref.agent===agent);
    return completed(ref,await receipt(ref));
  }
  return {run,reconcile};
}
