// T073/T074. Real SQLite, executor envelopes and deterministic monotonic
// time. A07 separately exercises the authenticated PSina listener and policy.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MachineAdapter } from '../examples/adapter/machine.mjs';
import { createSigner } from '../examples/adapter/proof.mjs';

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'psina-machine-'));
  const file = join(root, 'machine.sqlite');
  const signer = createSigner();
  const payload = {
    installation:'lode-a', executor_id:'agent1', version:1, generation:7,
    grant_id:randomUUID(), request_id:randomUUID(), project_id:'tide',
    object_type:'path', object_id:'assets', operation:'path.read', params:{revision:17}
  };
  const id = payload.request_id;
  const timers = new Map();
  const f = {
    payload, id, signer, file, checks:[], reports:[], now:0, ttl:5000, policy:true, revision:17,
    proof:signer.sign({...payload,action:'reserve'}),
    next:signer.sign({...payload,action:'continue'}),
    decision:{kind:'agent',owner_id:'artist',job_id:randomUUID(),decision_id:randomUUID(),generation:7},
    advance(ms) {
      this.now += ms;
      for (const [timer, due] of timers) {
        if (due <= this.now) {
          timers.delete(timer);
          timer();
        }
      }
    },
    long(prepare) { return {portions:2,continueProof:this.next,prepare}; }
  };
  const post = async input => {
    if (input.action === 'machine-result') {
      f.reports.push(input);
      return f.report ? f.report(input) : {ok:true,late:false};
    }
    const p = JSON.parse(Buffer.from(input.proof.payload,'base64url'));
    f.checks.push(p.action);
    const reply = {ok:true,...f.decision,payload:p,ttl_ms:f.ttl};
    return f.answer ? f.answer(reply) : reply;
  };
  f.options = {
    file, installation:payload.installation, post,
    authorize:(p,d) => f.policy && p.executor_id === 'agent1' && p.operation === 'path.read' &&
      p.object_id === 'assets' && d.owner_id === 'artist',
    current:p => f.revision === p.params.revision,
    now:() => f.now,
    schedule:(fn,delay) => { timers.set(fn, f.now + delay); return fn; },
    cancel:fn => timers.delete(fn)
  };
  f.reopen = (options = {}) => {
    f.adapter?.close();
    f.adapter = new MachineAdapter({...f.options,...options});
    return f.adapter;
  };
  t.after(() => {
    f.adapter?.close();
    rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  });
  f.reopen();
  return f;
}

test('simultaneous deliveries share one effect, durable receipt and acknowledgement', async t => {
  const f = fixture(t), a = f.adapter;
  const first = a.execute(f.proof);
  const duplicate = a.execute(f.proof);
  const conflict = f.signer.sign({...f.payload,action:'reserve',object_id:'another'});
  await assert.rejects(a.execute(conflict));
  const [r,other] = await Promise.all([first,duplicate]);
  assert.deepEqual(r, other);
  assert.deepEqual(f.checks,['reserve']);
  assert.equal(f.reports.length, 1);
  assert.equal(r.outcome, 'completed');
  assert.equal(r.reported, true);
  assert.equal(r.late, false);
  assert.equal(r.job_id, f.decision.job_id);
  assert.equal(r.grant_id, f.payload.grant_id);
  assert.equal(a.effect(f.id).object_id, 'assets');
  assert.deepEqual(a.receipt(f.id), r);
  const restarted = f.reopen();
  assert.deepEqual(await restarted.execute(f.proof), r);
  await assert.rejects(restarted.execute(conflict));
  assert.equal(f.checks.length, 1);
  assert.equal(f.reports.length, 1);
  assert.deepEqual(restarted.receipt(f.id), r);
  restarted.close();
  assert.throws(() => new MachineAdapter({...f.options,installation:'lode-b'}));
  const bytes = readFileSync(f.file);
  assert.ok(!bytes.includes(f.proof.payload) && !bytes.includes(f.proof.signature));
});

test('lost result response retries only the identical receipt and records late completion', async t => {
  const f = fixture(t);
  f.report = () => { throw new Error('Dropped result'); };
  const first = await f.adapter.execute(f.proof);
  assert.equal(first.outcome, 'completed');
  assert.equal(first.reported, false);
  assert.equal(first.late, null);
  const effect = f.adapter.effect(f.id);
  const a = f.reopen();
  f.report = () => ({ok:true,late:true});
  assert.deepEqual(a.pending(), [f.id]);
  assert.deepEqual(a.receipt(f.id), first);
  const [one,two] = await Promise.all([a.retry(f.id),a.retry(f.id)]);
  assert.deepEqual(one,two);
  assert.deepEqual(one,{...first,reported:true,late:true});
  assert.deepEqual(await a.retry(f.id),one);
  assert.equal(f.reports.length, 2);
  assert.deepEqual(f.reports[0], f.reports[1]);
  assert.deepEqual(f.checks,['reserve']);
  assert.deepEqual(a.effect(f.id), effect);
  assert.deepEqual(a.pending(), []);
  assert.deepEqual(f.reopen().receipt(f.id),one);
});

test('a lost reservation response permits only an explicit retry of the signed request', async t => {
  const f = fixture(t);
  const seen = new Set();
  f.answer = reply => {
    seen.add(reply.decision_id);
    if (f.checks.length === 1) throw new Error('Dropped reserve');
    return reply;
  };
  await assert.rejects(f.adapter.execute(f.proof));
  assert.equal(f.adapter.receipt(f.id),null);
  assert.equal(f.adapter.effect(f.id),null);
  const r = await f.adapter.execute(f.proof);
  assert.equal(r.outcome,'completed');
  assert.deepEqual([...seen],[r.decision_id]);
  assert.equal(f.reports.length,1);
});

test('a failed receipt insert rolls back the product effect in the same transaction', async t => {
  const f = fixture(t), a = f.adapter;
  const r = await a.execute(f.proof);
  const request_id = randomUUID();
  const other = f.signer.sign({...f.payload,action:'reserve',request_id});
  // The fake peer reuses a decision ID. The UNIQUE constraint fails after
  // the simulated effect INSERT, so the transaction must undo both writes.
  await assert.rejects(a.execute(other), /UNIQUE/);
  assert.equal(a.receipt(request_id), null);
  assert.equal(a.effect(request_id), null);
  assert.deepEqual(a.receipt(f.id), r);
  assert.equal(f.reports.length, 1);
  assert.equal(f.reopen().effect(request_id), null);
});

test('no effect or result before a matching authenticated decision', async t => {
  for (const fault of [
    () => { throw new Error('Disconnected'); },
    () => { throw Object.assign(new Error('Refused'),{status:403}); },
    () => ({ok:false,reason:'denied'}),
    r => ({...r,payload:{...r.payload,object_id:'other'}}),
    r => ({...r,payload:{...r.payload,params:{revision:18}}}),
    r => ({...r,payload:{...r.payload,public_key:createSigner().public_key}}),
    r => ({...r,kind:'installer'}),
    r => ({...r,generation:8})
  ]) {
    const f = fixture(t);
    f.answer = fault;
    await assert.rejects(f.adapter.execute(f.proof));
    assert.equal(f.adapter.effect(f.id),null);
    assert.equal(f.adapter.receipt(f.id),null);
    assert.equal(f.reports.length,0);
  }
});

test('both local checks are mandatory, synchronous and re-evaluated at commit', async t => {
  for (const fn of ['authorize','current']) {
    const f = fixture(t);
    f.adapter.close();
    assert.throws(() => new MachineAdapter({...f.options,[fn]:undefined}));
    const a = f.reopen({[fn]:async () => true});
    assert.equal((await a.execute(f.proof)).outcome,'cancelled');
    assert.equal(a.effect(f.id),null);
  }
  for (const change of ['policy','revision']) {
    const f = fixture(t);
    const r = await f.adapter.execute(f.proof,f.long(index => {
      if (index === 1) f[change] = change === 'policy' ? false : 18;
    }));
    assert.equal(r.outcome,'cancelled');
    assert.equal(f.adapter.effect(f.id),null);
    assert.deepEqual(f.checks,['reserve','continue','continue']);
    f.policy = true;
    f.revision = 17;
    assert.deepEqual(await f.adapter.execute(f.proof),r);
    assert.equal(f.reports.length,1);
  }
});

test('every portion and final effect require matching online decisions', async t => {
  const f = fixture(t);
  const wrong = f.signer.sign({...f.payload,action:'continue',grant_id:randomUUID()});
  await assert.rejects(f.adapter.execute(f.proof,{...f.long(() => {}),continueProof:wrong}));
  assert.deepEqual(f.checks,[]);
  const chunks = [];
  const r = await f.adapter.execute(f.proof,f.long((index,signal) => {
    assert.equal(signal.aborted,false);
    chunks.push(index);
    f.advance(4000);
  }));
  assert.deepEqual(chunks,[0,1]);
  assert.equal(r.outcome,'completed');
  assert.deepEqual(f.checks,['reserve','continue','continue']);
  assert.equal(f.now,8000);
  assert.equal(f.reports.length,1);
});

test('revocation, changed decision or a network failure prevents the next portion', async t => {
  for (const fault of [
    () => { throw new Error('Offline'); },
    () => ({ok:false,reason:'revoked'}),
    r => ({...r,generation:8}),
    r => ({...r,decision_id:randomUUID()}),
    r => ({...r,job_id:randomUUID()}),
    r => ({...r,owner_id:'other'})
  ]) {
    const f = fixture(t);
    const chunks = [];
    const result = await f.adapter.execute(f.proof,f.long(index => {
      chunks.push(index);
      f.answer = fault;
    }));
    assert.deepEqual(chunks,[0]);
    assert.deepEqual(f.checks,['reserve','continue']);
    assert.equal(result.outcome,'cancelled');
    assert.equal(f.adapter.effect(f.id),null);
    assert.equal(f.reports.length,1);
  }
});

test('hanging verification and preparation stop by five seconds or an earlier server deadline', async t => {
  for (const ttl of [5000,1200]) {
    for (const hang of ['prepare','continue']) {
      const f = fixture(t);
      const ready = Promise.withResolvers();
      const wait = Promise.withResolvers();
      let signal;
      f.ttl = ttl;
      f.answer = reply => { f.advance(250); return reply; };
      const run = f.adapter.execute(f.proof,f.long((index,stop) => {
        signal = stop;
        if (hang === 'prepare') {
          ready.resolve();
          return wait.promise;
        }
        f.answer = async reply => { ready.resolve(); await wait.promise; return reply; };
      }));
      await ready.promise;
      f.advance(ttl - 251);
      assert.equal(signal.aborted,false);
      f.advance(1);
      assert.equal(signal.aborted,true);
      assert.equal((await run).outcome,'cancelled');
      wait.resolve(true);
      assert.equal(f.adapter.effect(f.id),null);
      assert.equal(f.reports.length,1);
    }
  }
});

test('a stalled local check cannot apply an effect after the server deadline', async t => {
  const f = fixture(t);
  f.ttl = 700;
  const a = f.reopen({current:() => { f.now += f.ttl; return true; }});
  const result = await a.execute(f.proof);
  assert.equal(result.outcome,'cancelled');
  assert.equal(a.effect(f.id),null);
});

test('real monotonic clock interrupts a stalled portion within five seconds', async t => {
  const f = fixture(t);
  f.ttl = 200;
  const a = f.reopen({now:undefined,schedule:undefined,cancel:undefined});
  const start = performance.now();
  let stopped;
  const r = await a.execute(f.proof,f.long((index,signal) => new Promise(resolve => {
    signal.addEventListener('abort', () => {
      stopped = performance.now() - start;
      resolve();
    }, {once:true});
  })));
  assert.equal(r.outcome,'cancelled');
  assert.ok(stopped > 0 && stopped <= 5000);
  t.diagnostic('Stopped in ' + Math.round(stopped) + ' ms (200 ms server TTL)');
  assert.equal(a.effect(f.id),null);
});
