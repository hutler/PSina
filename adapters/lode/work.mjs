// Mapping belongs to the installation. A revision id selects exactly one
// depot, branch, revision and canonical file. No caller-supplied path suffix.
import {randomUUID} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {requireValid as check} from './bridge.mjs';

export function scope({adapter,installation,project,send,objects,executors}) {
  const mappings=structuredClone(objects), agents=structuredClone(executors);
  function match(id,selection) {
    const mapped=mappings.get(id);
    check(mapped && same(mapped,selection) && Number.isSafeInteger(mapped.revision));
    return {...mapped};
  }
  async function read(token,id,selection) {
    return adapter.read(token,{object_type:'revision',object_id:id,operation:'revision.read'},match(id,selection));
  }
  async function report(ref,receipt) {
    check(ref.request_id===receipt.request_id && ref.decision_id===receipt.decision_id);
    const result=await send({action:'machine-result',...ref,outcome:'completed',receipt_id:receipt.receipt_id});
    check(result.ok===true);
    return receipt;
  }
  async function reconcile(ref) {
    const {decision_id,request_id}=ref;
    const ids={decision_id,request_id};
    const receipt=await report(ids,await adapter.receipt(ids));
    return {...receipt,receiptOnly:true};
  }
  async function run({operation,selection,proof,continuation,prepare}) {
    check(['revision.read','shelf.propose'].includes(operation));
    const input=structuredClone(proof),next=structuredClone(continuation);
    const payload=JSON.parse(Buffer.from(input.payload,'base64url'));
    const {object_id,request_id,executor_id}=payload;
    const target=match(object_id,selection);
    const agent=agents.get(executor_id);
    check(agent && payload.action==='reserve' && payload.installation===installation &&
      payload.operation===operation && payload.project_id===project && payload.object_type==='revision' &&
      same(payload.params,{revision:target.revision}));
    const start=Date.now();
    const d=await send({action:'machine',proof:input});
    check(d.ok===true && same(d.payload,payload) && d.kind==='agent' && d.owner_id===agent.owner &&
      d.generation===payload.generation && d.ttl_ms>0 && d.ttl_ms<=5000 && d.decision_id);
    const ref={request_id,decision_id:d.decision_id};
    let sent=false,result;
    try {
      // Only a bounded, side-effect-free preparation fits in this adapter.
      // Refresh immediately before handing work to Lode, even for one use.
      const remaining=start+d.ttl_ms-Date.now();
      check(remaining>0 && remaining<=5000);
      if(prepare) await prepare(AbortSignal.timeout(remaining));
      const began=Date.now();
      check(began>=start && began<start+d.ttl_ms);
      const live=await send({action:'machine',proof:next});
      check(live.ok===true && same(live.payload,{...payload,action:'continue'}) &&
        ['decision_id','owner_id','job_id','kind','generation'].every(k=>live[k]===d[k]) &&
        live.ttl_ms>0 && live.ttl_ms<=5000);
      const expires_at_ms=began+live.ttl_ms;
      check(Date.now()>=began && Date.now()<expires_at_ms);
      sent=true;
      result=await adapter.work({...ref,...target,operation,expires_at_ms,
        subject:d.owner_id,agent:agent.name});
    } catch(error) {
      // A transport failure may conceal a committed shelf. Never try to
      // create a fresh one. Reconcile only the original decision and ID.
      if(sent && ![400,401,403,404,422].includes(error.status)) {
        try {return await reconcile(ref);}
        catch {throw Object.assign(new Error('Receipt pending'),{ref});}
      }
      await send({action:'machine-result',...ref,outcome:'cancelled',receipt_id:randomUUID()});
      throw error;
    }
    // Delivery can fail after commit, even with a definite HTTP denial.
    // No failure in this block may turn the recorded effect into cancellation.
    try {return await report(ref,result);}
    catch {
      try {return await report(ref,result);}
      catch {throw Object.assign(new Error('Receipt pending'),{ref});}
    }
  }
  return {run,reconcile,read};
}
