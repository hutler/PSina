import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {target,adjacent} from './lode-depot.mjs';
import {scope} from '../adapters/lode/work.mjs';

export async function testWork({adapter,session,site,api}) {
  const [,read,propose]=site.targets;
  const reader=await site.agent(read,{revision:2},{max_uses:2});
  const writer=await site.agent(propose,{revision:2});
  const cancelled=await site.agent(propose,{revision:2});
  const agents=[reader,writer,cancelled];
  const deliveries=[];
  let loseRead=false;
  const work=scope({adapter:{...adapter,async work(q) {
    const result=await adapter.work(q);
    if(loseRead && q.operation==='revision.read') throw new Error('Simulated read response loss');
    return result;
  }},installation:site.installation,project:site.project,async send(q) {
    if(q.action==='machine-result') {
      deliveries.push({...q});
      if(deliveries.length===1) throw Object.assign(new Error('Report denied'),{status:403});
    }
    return site.send(q);
  },
    objects:new Map([['rev2',target]]),
    executors:new Map(agents.map(a=>[a.executor_id,{name:'bot',owner:site.subject}]))});
  const command=(agent,operation)=>{
    const id=randomUUID();
    return {operation,selection:target,proof:agent.proof(id),continuation:agent.proof(id,'continue')};
  };
  const person=await work.read(session.token,'rev2',target);
  assert.equal(person.path,target.path);
  assert.equal(person.revision,2);
  await assert.rejects(work.read(session.token,'rev2',adjacent));
  const readCommand=command(reader,read.operation);
  await assert.rejects(work.run({...readCommand,selection:adjacent}));
  await assert.rejects(work.run({...readCommand,selection:{...target,revision:3}}));
  await assert.rejects(work.run({...readCommand,operation:propose.operation}));
  const seen=await work.run(readCommand);
  assert.equal(deliveries.length,2);
  assert.equal(deliveries[0].outcome,'completed');
  assert.deepEqual(deliveries[0],deliveries[1]);
  assert.equal(seen.object_id,person.object_id);
  assert.ok(seen.object_id);
  assert.equal(Buffer.from(seen.prefix_base64,'base64').toString(),'Environment\n');
  assert.equal(seen.prefix_base64,person.prefix_base64);
  loseRead=true;
  const lost=await work.run(command(reader,read.operation));
  assert.ok(lost.receiptOnly && !lost.prefix_base64 && !lost.path && !lost.object_id);
  // Exercise the product ACL independently of the adapter mapping.
  const probe={...adjacent,subject:site.subject,agent:'bot',operation:read.operation,
    request_id:randomUUID(),decision_id:randomUUID(),expires_at_ms:Date.now()+4900};
  await assert.rejects(adapter.work(probe),e=>e.status===403);
  await assert.rejects(adapter.work({...probe,...target,operation:'shelf.submit'}),
    e=>e.status===403);
  const offer=command(writer,propose.operation);
  await assert.rejects(work.run({...offer,operation:'shelf.submit'}));
  const shelf=await work.run(offer);
  assert.ok(Number.isSafeInteger(shelf.shelf_id) && !shelf.duplicate);
  assert.equal(shelf.object_id,seen.object_id);
  const replay=await work.reconcile(shelf);
  assert.ok(replay.duplicate && replay.receipt_id===shelf.receipt_id && replay.shelf_id===shelf.shelf_id);
  await assert.rejects(work.run(offer));
  const submit=await api('/depots/game/shelves/'+shelf.shelf_id+'/submit',
    {token:session.token,body:{version:1}});
  assert.equal(submit.status,401);
  let interrupted=false;
  await assert.rejects(work.run({...command(cancelled,propose.operation),prepare:async()=>{
    await cancelled.revoke();
    interrupted=true;
  }}));
  assert.ok(interrupted);
  const cancelledResult=deliveries.at(-1);
  assert.equal(cancelledResult.outcome,'cancelled');
  await assert.rejects(adapter.receipt({request_id:cancelledResult.request_id,
    decision_id:cancelledResult.decision_id}),e=>e.status===404);
  console.log(JSON.stringify({T103:site.installation,read:seen.decision_id,shelf:shelf.shelf_id,
    proposal:shelf.decision_id,receipt:shelf.receipt_id,denied:['neighbor','other revision','submit','revoked']}));
}
