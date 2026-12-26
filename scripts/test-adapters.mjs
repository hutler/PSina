// A06. Two independent product backends and one standalone control.
import assert from 'node:assert/strict';
import {setTimeout as delay} from 'node:timers/promises';
import {access} from './access-lab.mjs';
import {withAdapters} from './adapter-lab.mjs';

await withAdapters(async ({db,owner,project,subject,local_id,read,write,matrix,request,a,b,c,control}) => {
  const plan = [...await request('reader',read,[a,b]),...await request('writer',write,[a,b])];
  assert.equal((await matrix()).rights.length,0);
  a.drop = true;
  await assert.rejects(a.client.sync(),/lost receipt/);
  assert.equal(a.client.state().pendingAck,true);
  assert.equal((await a.status()).reason,'outcome_unknown');
  assert.equal(await a.client.check(a.input),false);
  await b.client.sync();
  await b.client.sync();
  assert.equal((await matrix()).rights.length,1);
  a.client.close();
  a.client = a.open();
  await a.client.sync();
  const repeats = await Promise.all([a.send(a.lost),a.send(a.lost)]);
  assert.ok(repeats.every(reply=>reply.ok));
  await assert.rejects(a.send({...a.lost,results:[]}),{status:403});
  const actual = await matrix();
  assert.equal(actual.rights.length,3);
  assert.deepEqual(actual.requests.map(r=>r.status).sort(),['confirmed','confirmed','confirmed','unsupported']);
  const ops = sim => sim.client.state().assignments.map(row=>row.operation).sort();
  assert.deepEqual(ops(a),['path.read','path.write']);
  assert.deepEqual(ops(b),['path.read']);
  for (const sim of [a,b]) {
    console.log(JSON.stringify({A06:'delivery',server:sim.installation,planned:['path.read','path.write'],
      requests:plan.filter(r=>r.installation_id===sim.installation).map(r=>({id:r.id,
        result:actual.requests.find(t=>t.id===r.id).status})),actual:ops(sim)}));
  }
  const [more] = await request('extra',read,[a]);
  await a.client.sync();
  await a.client.sync();
  assert.equal(ops(a).length,3);
  const extra = (await matrix()).requests.find(r=>r.id===more.id);
  await access(owner,'revoke',{id:extra.id,expected:extra.version});
  await a.client.sync();
  await a.client.sync();
  assert.deepEqual(ops(a),['path.read','path.write']);
  assert.equal(await a.client.check(b.input),false);
  assert.equal(await b.client.check({...b.input,...write}),false);
  a.localPermission = false;
  assert.equal(await a.client.check(a.input),false);
  a.localPermission = true;
  assert.equal(await a.client.check({...a.input,...write}),true);
  assert.equal(await a.client.check(a.input),true);
  assert.equal(await b.client.check(b.input),true);
  const {generation,sequence} = a.client.state();
  const old = {...a.input,action:'check',generation,sequence};
  const online = await Promise.all([a.send(old),a.send(old)]);
  assert.ok(online.every(r=>r.allowed && r.ttl_ms>0 && r.ttl_ms<=60000));
  a.online = false;
  assert.equal(await a.client.check(a.input),true);
  assert.equal(await a.client.check({...a.input,...write}),false);
  assert.equal(await a.client.check({...a.input,kind:'agent'}),false);
  const t0 = performance.now();
  assert.equal((await access(owner,'exclude',{project,subject})).ok,true);
  await b.client.sync();
  await b.client.sync();
  const elapsed = Math.ceil(performance.now()-t0);
  assert.ok(elapsed<10000);
  assert.equal((await b.status()).waiting,false);
  assert.equal((await matrix()).rights.length,0);
  assert.equal(await b.client.check(b.input),false);
  assert.equal((await a.send(old)).allowed,false);
  await delay(10100);
  await b.client.sync();
  const blocked = await a.status();
  assert.ok(blocked.waiting && blocked.overdue && blocked.last_contact);
  assert.equal(blocked.reason,'ack_timeout');
  assert.equal((await b.status()).reason,'synchronized');
  assert.equal(a.client.state().mode,'managed');
  a.online = true;
  const sync = await a.client.sync();
  assert.ok(sync.snapshot && sync.generation>generation && sync.sequence>sequence+1);
  await a.client.sync();
  const final = await a.status();
  assert.ok(final.last_sync && !final.waiting);
  assert.equal((await a.send(old)).allowed,false);
  a.online = false;
  assert.equal(await a.client.check(a.input),false);
  a.online = true;
  assert.deepEqual(ops(a),[]);
  assert.deepEqual(ops(b),[]);
  await a.setMode('standalone');
  assert.equal(a.client.local(a.shared,null),false);
  assert.equal(a.client.local(a.session,local_id),false);
  assert.equal(a.client.local(a.client.issue('session',local_id),local_id),true);
  assert.equal(b.client.state().mode,'managed');
  assert.deepEqual(c.client.state(),control);
  assert.equal(c.client.local(c.session,local_id),true);
  const {rows} = await db.migrator.query(`SELECT installation_id, array_agg(generation::int ORDER BY sequence) AS generations
    FROM psina.adapter_events GROUP BY installation_id ORDER BY installation_id`);
  assert.equal(rows.length,2);
  console.log(JSON.stringify({A06:'revocation',available_ms:elapsed,disconnected:blocked.reason,
    last_contact:blocked.last_contact,reconciled:final.last_sync,event:final.event_id,old_generation:generation,
    new_generation:final.generation,stale_rejected:true,standalone:'unchanged',history:rows}));
});
