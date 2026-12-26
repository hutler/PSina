// T063–65. Local SQLite and real product enforcement, with a deterministic
// server clock and transport faults. The separate A06 lab exercises mTLS.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { test } from 'node:test';
import { Adapter } from '../examples/adapter/client.mjs';
import { WorkGuard } from '../examples/adapter/work.mjs';

const random = () => randomBytes(32).toString('base64url');
const origin = Date.UTC(2030, 0, 1);
const time = seconds => new Date(origin + seconds * 1000).toISOString();
const target = {principal_id:'artist', local_id:'alice', project_id:'tide', object_type:'path', object_id:'assets'};
const read = {...target, operation:'path.read'};
const write = {...target, operation:'path.write'};
const grant = (fields = {}) => ({...read, request_id:randomUUID(), version:4, local_project:'tide-1',
  local_role:'reader', expires_at:time(600), ...fields});
const pending = ({request_id, version}) => ({request_id, version, action:'apply', removal:false});
const rejected = status => Object.assign(new Error('Refused'), {status});

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'psina-adapter-'));
  const file = join(root, 'product.sqlite');
  const proof = random();
  const f = {
    file, proof, wall:0, mono:0, connected:true, permits:true, calls:[], acks:[], reports:[],
    query:{...read, access_token:random()},
    frame:{schema_version:1, installation:'lode-a', sequence:0, generation:1, event_id:null,
      assignments:[], pending:[], mode:'standalone', pilot:[], inventory_id:null},
    at(seconds) { this.wall = this.mono = seconds * 1000; },
    change(fields = {}, step = 1) {
      this.frame = {...this.frame, sequence:this.frame.sequence + step, generation:this.frame.generation + step,
        event_id:randomUUID(), pending:[], ...fields};
    },
    async transition(mode, pilot = [], assignments = []) {
      if (mode === 'managed' && this.frame.mode === 'standalone') await this.transition('pilot',['alice']);
      const inventory = await this.adapter.inventory(proof);
      this.change({mode, pilot, assignments, inventory_id:inventory.inventory_id});
      return this.adapter.sync();
    }
  };
  const post = async body => {
    f.calls.push(body.action);
    if (!f.connected) throw new Error('Offline');
    if (body.action === 'inventory') {
      f.reports.push(body);
      return {ok:true};
    }
    if (body.action === 'ack') {
      f.acks.push(body);
      if (f.ack) return f.ack(body);
      f.frame.event_id = null;
      f.frame.pending = [];
      return {ok:true};
    }
    if (body.action === 'check') {
      const reading = body.operation.endsWith('.read');
      const answer = {allowed:true, read:reading, ttl_ms:reading ? 120000 : 0,
        sequence:f.frame.sequence, generation:f.frame.generation};
      return f.decide ? f.decide(answer) : answer;
    }
    assert.ok(body.action === 'snapshot' || body.action === 'poll');
    return {...f.frame, snapshot:body.action === 'snapshot'};
  };
  f.options = {
    file, installation:f.frame.installation, post, users:['alice','bob'],
    exceptions:['local-recovery'], authorship:['revision-17'],
    accepts:a => a.object_id === 'assets' && a.object_type === 'path' && a.local_project === 'tide-1' &&
      ((a.operation === 'path.read' && a.local_role === 'reader') ||
       (a.operation === 'path.write' && a.local_role === 'writer')),
    authorize:() => f.permits,
    verifyRecovery:async supplied => supplied === proof,
    now:() => origin + f.wall, monotonic:() => f.mono
  };
  f.reopen = () => {
    f.adapter?.close();
    f.adapter = new Adapter(f.options);
    return f.adapter;
  };
  t.after(() => {
    f.adapter?.close();
    rmSync(root, {recursive:true, force:true, maxRetries:5, retryDelay:100});
  });
  f.reopen();
  return f;
}

test('a product must supply its local authorization policy', t => {
  const f = fixture(t);
  f.adapter.close();
  const {authorize, ...unconfigured} = f.options;
  assert.throws(() => new Adapter(unconfigured), /Invalid adapter/);
});

test('independent requests, unsupported scope, atomic acknowledgement and exactly one local effect on retry', async t => {
  const f = fixture(t);
  const a = grant(), b = grant(), wider = grant({local_role:'admin'});
  const unlinked = grant({local_id:'missing'}), empty = grant(), removal = grant();
  f.change({assignments:[a,b,wider,unlinked], pending:[a,b,wider,unlinked,empty].map(pending)
    .concat({...pending(removal), removal:true})});
  f.ack = async () => { throw new Error('Lost acknowledgement'); };
  await assert.rejects(f.adapter.sync());
  assert.equal(f.adapter.state().pendingAck, true);
  assert.deepEqual(f.adapter.state().assignments, [a,b]);
  assert.deepEqual(f.acks[0].results.map(row => row.outcome),
    ['confirmed','confirmed','unsupported','denied','denied','confirmed']);
  const restarted = f.reopen();
  f.ack = undefined;
  f.calls.length = 0;
  await restarted.sync();
  assert.deepEqual(f.calls, ['ack','snapshot']);
  assert.deepEqual(f.acks[1], f.acks[0]);
  assert.deepEqual(restarted.state().assignments, [a,b]);
  f.change({assignments:[b], pending:[{request_id:a.request_id, version:6, action:'revoke'}]});
  const result = await restarted.sync();
  assert.equal(result.results[0].outcome, 'revoked');
  assert.deepEqual(result.assignments, [b]);
  assert.equal(result.pendingAck, false);
});

test('reject conflicting retries and outdated acknowledgements, then reconcile a full snapshot', async t => {
  const f = fixture(t);
  const a = grant();
  f.change({assignments:[a], pending:[pending(a)]});
  const first = structuredClone(f.frame);
  await f.adapter.sync();
  f.frame = structuredClone(first);
  await f.adapter.sync();
  assert.deepEqual(f.acks[0], f.acks[1]);
  f.frame = {...first, assignments:[{...a, local_role:'admin'}]};
  await assert.rejects(f.adapter.sync());
  assert.equal(f.adapter.state().reconcile, true);
  assert.equal(f.acks.length, 2);
  f.change({assignments:[a]});
  f.ack = () => {
    f.ack = undefined;
    f.change({assignments:[]});
    throw rejected(403);
  };
  f.calls.length = 0;
  const result = await f.adapter.sync();
  assert.deepEqual(f.calls, ['snapshot','ack','snapshot','ack']);
  assert.deepEqual(result.assignments, []);
  assert.equal(result.reconcile, false);
});

test('recovery verification and immutable inventory gate pilot, managed operation and controlled return', async t => {
  const f = fixture(t), a = f.adapter;
  const session = a.issue('session','alice');
  const shared = a.issue('key', null);
  const personal = a.issue('key','alice');
  const bob = a.issue('session','bob');
  const retired = a.issue('key','bob');
  assert.equal(a.revoke(retired), true);
  assert.equal(a.local(session,'alice'), true);
  assert.equal(a.local(session,'bob'), false);
  assert.equal(a.local(shared,null), true);
  assert.equal(a.local(shared,'alice'), false);
  await assert.rejects(a.inventory(random()));
  assert.equal(f.reports.length, 0);
  assert.equal(a.local(f.proof,'alice'), false);
  const pilot = await f.transition('pilot',['alice'],[grant()]);
  assert.equal(pilot.snapshot, true);
  const report = f.reports[0];
  assert.ok(report.recovery_verified && report.inventory_id === pilot.inventory_id);
  assert.deepEqual(report.users, ['alice','bob']);
  assert.deepEqual(report.exceptions, ['local-recovery']);
  assert.deepEqual(report.authorship, ['revision-17']);
  assert.equal(report.sessions.length, 2);
  assert.equal(report.keys.filter(k => k.revoked).length, 1);
  assert.equal(a.local(session,'alice'), false);
  assert.equal(a.local(personal,'alice'), false);
  assert.equal(a.local(shared,null), false);
  assert.equal(a.local(bob,'bob'), true);
  assert.throws(() => a.issue('key','alice'));
  assert.throws(() => a.issue('key',null));
  f.connected = false;
  await assert.rejects(a.sync());
  assert.equal(a.state().mode, 'pilot');
  assert.equal(a.local(bob,'bob'), true);
  f.connected = true;
  await f.transition('managed',[],[grant()]);
  assert.equal(a.local(bob,'bob'), false);
  assert.throws(() => a.issue('session','bob'));
  const returned = await f.transition('standalone');
  assert.equal(returned.snapshot, true);
  const local = f.reopen();
  assert.equal(local.state().mode, 'standalone');
  for (const [token,id] of [[session,'alice'],[personal,'alice'],[shared,null],[bob,'bob'],[retired,'bob']]) {
    assert.equal(local.local(token,id), false);
  }
  assert.equal(local.local(local.issue('session','bob',1000),'bob'), true);
  const temporary = local.issue('key','alice',1000);
  f.at(1);
  assert.equal(local.local(temporary,'alice'), false);
  local.close();
  assert.throws(() => new Adapter({...f.options, installation:'lode-b'}));
  const data = readFileSync(f.file);
  for (const secret of [session,personal,shared,bob,retired,f.proof]) {
    assert.ok(!data.includes(secret) && !JSON.stringify(report).includes(secret), 'No bearer material at rest or in inventory');
  }
});

test('unsolicited, stale and locally changed inventory cannot enable a new mode', async t => {
  for (const fault of ['unapproved','changed','expired','noPilot']) {
    const f = fixture(t);
    const report = await f.adapter.inventory(f.proof);
    if (fault === 'changed') f.adapter.issue('key','bob');
    if (fault === 'expired') f.at(300);
    const mode = fault === 'noPilot' ? 'managed' : 'pilot';
    f.change({mode, pilot:mode === 'pilot' ? ['alice'] : [],
      inventory_id:fault === 'unapproved' ? randomUUID() : report.inventory_id});
    await assert.rejects(f.adapter.sync());
    assert.equal(f.adapter.state().mode, 'standalone');
    assert.equal(f.adapter.state().reconcile, true);
    assert.equal(f.acks.length, 0);
  }
});

test('t=0 confirmed human read, t=3 partition and revoke, t=13 pending, t=60 hard stop', async t => {
  const f = fixture(t), a = f.adapter;
  await f.transition('managed',[],[grant(), grant({...write, local_role:'writer'})]);
  f.at(0);
  assert.equal(await a.check(f.query), true);
  assert.equal(await a.check({...f.query,...write}), true);
  f.at(3);
  f.connected = false;
  f.change({assignments:[]});
  assert.equal(await a.check({...f.query,...write}), false);
  assert.equal(await a.check({...f.query,kind:'agent'}), false);
  assert.equal(await a.check({...f.query,kind:'service'}), false);
  assert.equal(await a.check({...f.query,access_token:random()}), false);
  assert.equal(await a.check(f.query), true);
  f.at(13);
  await assert.rejects(a.sync());
  assert.equal(a.state().mode, 'managed');
  assert.ok(a.state().generation < f.frame.generation);
  assert.equal(await a.check(f.query), true);
  f.at(59.999);
  assert.equal(await a.check(f.query), true);
  f.at(60);
  assert.equal(await a.check(f.query), false);
  f.at(61);
  assert.equal(await a.check(f.query), false);
});

test('t=7 delivered withdrawal flushes immediately, a delayed generation cannot restore it', async t => {
  const f = fixture(t), a = f.adapter;
  await f.transition('managed',[],[grant()]);
  const earlier = structuredClone(f.frame);
  assert.equal(await a.check(f.query), true);
  f.at(3);
  f.connected = false;
  f.change({assignments:[]});
  f.at(6.999);
  assert.equal(await a.check(f.query), true);
  f.at(7);
  f.connected = true;
  await a.sync();
  assert.equal(await a.check(f.query), false);
  f.frame = earlier;
  await assert.rejects(a.sync());
  assert.ok(a.state().generation > earlier.generation && a.state().reconcile);
  assert.equal(await a.check(f.query), false);
});

test('t=4 grant expiry, server TTL and in-flight latency all limit cached reads', async t => {
  for (const type of ['grant','session','monotonic']) {
    const f = fixture(t), a = f.adapter;
    await f.transition('managed',[],[grant({expires_at:type === 'grant' ? time(4) : time(600)})]);
    f.decide = answer => {
      f.at(1.5);
      return {...answer, ttl_ms:type === 'grant' ? 60000 : 4000};
    };
    assert.equal(await a.check(f.query), true);
    f.connected = false;
    f.at(3.999);
    assert.equal(await a.check(f.query), true);
    if (type === 'monotonic') f.mono = 4000;
    else f.at(4);
    assert.equal(await a.check(f.query), false);
    f.at(4.001);
    assert.equal(await a.check(f.query), false);
  }
});

test('cache is bound to the exact decision, current product role, generation and process', async t => {
  const f = fixture(t);
  await f.transition('managed',[],[grant()]);
  for (const field of ['principal_id','local_id','project_id','object_type','object_id','operation','access_token']) {
    f.connected = true;
    assert.equal(await f.adapter.check(f.query), true);
    f.connected = false;
    assert.equal(await f.adapter.check({...f.query,[field]:'other'}), false);
  }
  f.permits = false;
  assert.equal(await f.adapter.check(f.query), false);
  f.permits = true;
  assert.equal(await f.adapter.check(f.query), false);
  f.connected = true;
  assert.equal(await f.adapter.check(f.query), true);
  f.decide = () => { throw rejected(403); };
  assert.equal(await f.adapter.check(f.query), false);
  f.decide = null;
  f.connected = false;
  assert.equal(await f.adapter.check(f.query), false);
  f.connected = true;
  assert.equal(await f.adapter.check(f.query), true);
  f.change({}, 3);
  f.calls.length = 0;
  await f.adapter.sync();
  assert.deepEqual(f.calls, ['poll','snapshot','ack']);
  f.connected = false;
  assert.equal(await f.adapter.check(f.query), false);
  f.connected = true;
  assert.equal(await f.adapter.check(f.query), true);
  const restarted = f.reopen();
  f.connected = false;
  assert.equal(await restarted.check(f.query), false);
  f.connected = true;
  await restarted.sync();
  f.connected = false;
  assert.equal(await restarted.check(f.query), false);
  assert.ok(!readFileSync(f.file).includes(f.query.access_token));
});

test('a late successful check cannot win a concurrent revoke', async t => {
  const f = fixture(t), a = f.adapter;
  await f.transition('managed',[],[grant()]);
  const gate = Promise.withResolvers();
  f.decide = async answer => { await gate.promise; return answer; };
  const check = a.check(f.query);
  f.change({assignments:[]});
  await a.sync();
  gate.resolve();
  assert.equal(await check, false);
});

test('a newer position observed by check survives restart and blocks a delayed snapshot', async t => {
  const f = fixture(t);
  await f.transition('pilot',['alice'],[grant()]);
  assert.equal(await f.adapter.check(f.query), true);
  f.decide = answer => ({...answer, allowed:false, sequence:answer.sequence + 2, generation:answer.generation + 2});
  assert.equal(await f.adapter.check(f.query), false);
  const restarted = f.reopen();
  await assert.rejects(restarted.sync());
  assert.equal(restarted.state().reconcile, true);
  f.decide = null;
  assert.equal(await restarted.check(f.query), false);
  f.change({assignments:[]}, 2);
  await restarted.sync();
  assert.equal(restarted.state().reconcile, false);
  assert.deepEqual(restarted.state().assignments, []);
});

test('work stops by t=8 after the last online check at t=3, even while the next check hangs', async () => {
  let ms = 0, alarm, calls = 0;
  const pending = Promise.withResolvers();
  const work = new WorkGuard(() => ++calls < 3 ? true : pending.promise, {
    now:() => ms, schedule:(fn, delay) => alarm = {fn, at:ms + delay}, cancel:() => { alarm = null; }
  });
  assert.equal(await work.next(), true);
  ms = 3000;
  assert.equal(await work.next(), true);
  ms = 7000;
  const blocked = work.next();
  assert.equal(alarm.at, 8000);
  assert.equal(work.signal.aborted, false);
  ms = 8000;
  alarm.fn();
  assert.equal(work.signal.aborted, true);
  assert.equal(await blocked, false);
  pending.resolve(true);
  assert.equal(await work.next(), false);
  assert.equal(calls, 3);
});

test('untrusted time and a failed gap snapshot invalidate all offline evidence', async t => {
  const f = fixture(t), a = f.adapter;
  await f.transition('pilot',['alice'],[grant()]);
  f.at(2);
  assert.equal(await a.check(f.query), true);
  f.connected = false;
  f.wall = 1000;
  assert.equal(await a.check(f.query), false);
  f.at(3);
  assert.equal(await a.check(f.query), false);
  f.connected = true;
  assert.equal(await a.check(f.query), true);
  f.change({}, 3);
  f.frame.schema_version = 2;
  await assert.rejects(a.sync());
  f.connected = false;
  assert.equal(await a.check(f.query), false);
  assert.equal(a.state().reconcile, true);
});

test('opt-in polling coalesces overlapping calls and close stops the timer', async t => {
  const f = fixture(t);
  const first = f.adapter.sync();
  assert.equal(f.adapter.sync(), first);
  await first;
  f.adapter.start(10);
  const deadline = Date.now() + 2000;
  while (f.calls.length < 3 && Date.now() < deadline) await sleep(10);
  assert.ok(f.calls.length >= 3);
  f.adapter.close();
  const total = f.calls.length;
  await sleep(30);
  assert.equal(f.calls.length, total);
});
