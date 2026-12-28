// A20.2 uses separate on-disk databases, a real process exit and no HTTP or
// product credentials. All identifiers below refer to synthetic objects.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {fileURLToPath} from 'node:url';
import {createOutbox,createJournal} from '../../activity/journal.mjs';

const binding = {studio:'studio',installation:'files-a',project:'tide',source:'files'};
const north = {...binding,project:'north'};
const other = {...binding,installation:'files-b'};
const retention = 30*86400000;
let clock = Date.parse('2026-12-27T09:00:00Z');
const now = () => clock;
const stream = 'tide-1';
function event(sequence,object_id,object_version=1,verb='created',b=binding,stream_id=stream) {
  return {schema_major:1,event_id:b.project+'-'+stream_id+'-'+sequence,installation_id:b.installation,
    project_id:b.project,stream_id,sequence,object_type:'share',object_id,object_version,
    kind:'share.'+verb,occurred_at:new Date(now()).toISOString()};
}
const first = event(1,'first');
if (process.argv[2] === '--stop-before-ack') {
  const sink = new DatabaseSync(process.argv[3]);
  const receipt = createJournal(sink,{now}).accept(binding,[first]);
  assert.equal(receipt.sequence,1);
  // Exit before the caller can receive the acknowledgement or close SQLite.
  process.exit(73);
}

const dir = mkdtempSync(join(process.env.RUNNER_TEMP,'activity-journal-'));
const producer = join(dir,'source.db'), consumer = join(dir,'receiver.db');
const ids = (journal,b=binding) => journal.list(b).map(e => e.object_id).sort();
let sourceDb, sinkDb;
try {
  sourceDb = new DatabaseSync(producer);
  let source = createOutbox(sourceDb,{now,limit:2});
  sourceDb.exec('CREATE TABLE business(id TEXT PRIMARY KEY) STRICT');
  const write = (db,events) => db.prepare('INSERT INTO business VALUES(?)').run(events[0].object_id);
  assert.throws(() => source.commit(binding,[first],(db,events) => {
    write(db,events);
    throw Error('abort');
  }),/abort/);
  assert.equal(sourceDb.prepare('SELECT count(*) AS n FROM business').get().n,0);
  assert.equal(source.status(binding).sequence,0);
  source.commit(binding,[first],write);
  source.commit(binding,[first],write);
  assert.equal(sourceDb.prepare('SELECT count(*) AS n FROM business').get().n,1);
  assert.equal(source.pending(binding).length,1);
  const stopped = spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--stop-before-ack',consumer],
    {windowsHide:true,timeout:30000});
  assert.equal(stopped.status,73);
  assert.equal(stopped.stdout.length,0);
  sourceDb.close();
  sourceDb = new DatabaseSync(producer);
  source = createOutbox(sourceDb,{now,limit:2});
  sinkDb = new DatabaseSync(consumer);
  const journal = createJournal(sinkDb,{now});
  assert.deepEqual(ids(journal),['first']);
  assert.equal(source.pending(binding).length,1);
  assert.equal(source.flush(binding,journal).pending,0);
  journal.accept(binding,[first,first]);
  assert.deepEqual(ids(journal),['first']);
  assert.equal(journal.list(binding),journal.list(binding));
  assert.ok(Object.isFrozen(journal.list(binding)[0]));

  // The trusted channel, not the envelope, defines the namespace.
  assert.throws(() => journal.accept(north,[first]));
  assert.throws(() => journal.accept(other,[first]));
  assert.throws(() => journal.accept(binding,[{...first,name:'forbidden'}]));
  assert.throws(() => journal.accept(binding,[{...first,name:'x'.repeat(8192)}]));
  assert.throws(() => journal.accept(binding,Array(101).fill(first)));
  const independent = event(1,'independent',1,'created',other);
  source.commit(other,[independent]);
  source.flush(other,journal);
  assert.deepEqual(ids(journal,other),['independent']);
  const conflict = journal.accept(binding,[{...first,object_id:'forged'}]);
  assert.equal(conflict.conflict,true);
  assert.deepEqual(ids(journal),[]);
  assert.deepEqual(ids(journal,other),['independent']);
  assert.throws(() => source.ack(other,conflict),/receipt/);
  const incident = journal.issues(binding).find(row => row.reason === 'conflict');
  assert.equal(incident.count,1);
  assert.notEqual(incident.previous,incident.incoming);
  assert.ok(!JSON.stringify(incident).includes('forged'));
  assert.throws(() => source.commit(binding,[{...first,kind:'share.updated'}]),/conflict/);
  source.sync(binding,journal);
  assert.deepEqual(ids(journal),['first']);
  const samePosition = journal.accept(binding,[{...first,event_id:'reused-position'}]);
  assert.equal(samePosition.conflict,true);
  source.sync(binding,journal);

  // The network path reconstructs a complete snapshot before a single apply.
  const cut = JSON.parse(JSON.stringify(source.snapshot(binding)));
  const foreign = source.snapshot(other);
  const row = cut.rows[0];
  const body = JSON.parse(row.value);
  const adjust = fields => ({...row,value:JSON.stringify({...body,...fields})});
  for (const invalid of [
    foreign, {...cut,extra:'forbidden'}, {...cut,sequence:-1}, {...cut,sequence:0},
    {...cut,stream:'x'}, {...cut,rows:[]}, {...cut,rows:[row,row]},
    {...cut,rows:foreign.rows}, {...cut,rows:[{...foreign.rows[0],value:null}]},
    ...[{...row,version:0},{...row,version:2},{...row,gone:1},{...row,gone:true},
      {...row,extra:1},{...row,value:'x'.repeat(8193)},adjust({project_id:'north'}),
      adjust({installation_id:'files-b'}),adjust({object_id:'another'}),adjust({sequence:2})]
      .map(changed => ({...cut,rows:[changed]}))
  ]) {
    assert.throws(() => journal.apply(binding,invalid));
    assert.deepEqual(ids(journal),['first']);
  }
  const changedCut = {...cut,rows:[adjust({kind:'share.updated'})]};
  assert.equal(journal.apply(binding,changedCut).conflict,true);
  assert.deepEqual(ids(journal),[]);
  const confirmation = journal.apply(binding,cut);
  assert.throws(() => source.confirmSnapshot(other,confirmation),/receipt/);
  assert.equal(source.confirmSnapshot(binding,confirmation).reconcile,false);
  assert.deepEqual(ids(journal),['first']);

  // The removal arrives first. Merely replaying the missing row cannot lift
  // the fence. The source must confirm the complete cut, including tombstones.
  const second = event(2,'withdrawn'), deleted = event(3,'withdrawn',2,'deleted');
  source.commit(binding,[second,deleted]);
  const gap = journal.accept(binding,[deleted]);
  assert.deepEqual([gap.sequence,gap.reconcile],[1,true]);
  assert.deepEqual(ids(journal),[]);
  journal.accept(binding,[second]);
  assert.deepEqual(ids(journal),[]);
  source.ack(binding,gap);
  assert.equal(source.status(binding).reconcile,true);
  assert.equal(source.flush(binding,journal).reconcile,false);
  assert.throws(() => journal.apply(binding,cut),/stale_snapshot/);
  const truncated = source.snapshot(binding);
  truncated.rows.pop();
  assert.throws(() => journal.apply(binding,truncated),/stale_snapshot/);
  assert.deepEqual(ids(journal),['first']);
  journal.accept(binding,[second]);
  source.commit(binding,[event(4,'withdrawn',1),event(5,'withdrawn',2,'updated')]);
  source.flush(binding,journal);
  assert.deepEqual(ids(journal),['first']);
  assert.ok(journal.issues(binding).some(i => i.reason === 'gap'));

  const sixth = event(6,'fresh'), seventh = event(7,'queued');
  source.commit(binding,[sixth,seventh]);
  const elsewhere = event(1,'other-project',1,'created',north,'north-1');
  source.commit(north,[elsewhere]);
  assert.equal(source.status(north).reconcile,true);
  assert.equal(source.status(binding).pending,2);
  assert.equal(source.status(north).pending,0);
  source.flush(north,journal);
  assert.deepEqual(ids(journal,north),['other-project']);
  source.commit(binding,[event(8,'first',1,'revoked')]);
  assert.equal(source.status(binding).reconcile,true);
  assert.ok(source.issues(binding).some(i => i.reason === 'overflow'));
  source.flush(binding,journal);
  assert.deepEqual(ids(journal),['fresh','queued']);
  assert.deepEqual(ids(journal,north),['other-project']);

  const next = event(1,'rotated',1,'created',binding,'tide-2');
  source.rotate(binding,'tide-2');
  source.commit(binding,[next]);
  assert.equal(journal.accept(binding,[next]).reconcile,true);
  assert.deepEqual(ids(journal),[]);
  source.sync(binding,journal);
  assert.deepEqual(ids(journal),['rotated']);
  assert.throws(() => journal.accept(binding,[first]),/retired/);
  assert.throws(() => source.rotate(binding,stream),/retired/);
  source.commit(binding,[event(2,'withdrawn',1,'created',binding,'tide-2')]);
  source.flush(binding,journal);
  assert.deepEqual(ids(journal),['rotated']);

  const outstanding = event(3,'rotated',2,'revoked',binding,'tide-2');
  source.commit(binding,[outstanding]);
  clock += retention-1;
  assert.deepEqual(ids(journal),['rotated']);
  clock++;
  assert.equal(source.clean().queues,1);
  assert.ok(journal.clean().references > 0);
  assert.deepEqual(ids(journal),[]);
  source.sync(binding,journal);
  assert.equal(journal.accept(binding,[next]).sequence,3);
  assert.deepEqual(ids(journal),[]);
  for (const db of [sourceDb,sinkDb]) {
    assert.equal(db.prepare('SELECT count(*) AS n FROM activity_frontier WHERE value IS NOT NULL').get().n,0);
    assert.equal(db.prepare('SELECT count(*) AS n FROM activity_queue').get().n,0);
  }
  source.commit(binding,[event(4,'rotated',2,'updated',binding,'tide-2')]);
  source.flush(binding,journal);
  assert.deepEqual(ids(journal),[]);
  assert.equal(journal.accept(binding,[{...next,object_id:'forged-again'}]).conflict,true);
  assert.deepEqual(ids(journal),[]);
  source.sync(binding,journal);
  assert.deepEqual(ids(journal),[]);
} finally {
  if (sourceDb?.isOpen) sourceDb.close();
  if (sinkDb?.isOpen) sinkDb.close();
  rmSync(dir,{recursive:true,force:true,maxRetries:5,retryDelay:200});
}
const out = join(process.env.RUNNER_TEMP,'a20');
mkdirSync(out,{recursive:true});
const result = {commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,
  atomic:true,exitBeforeAck:true,duplicates:0,conflict:true,gapRecovered:true,
  wrongChannelRejected:true,snapshotBoundaries:true,generationFence:true,installationLimit:2,
  expiryDays:30,resurrections:0};
writeFileSync(join(out,'journal.json'),JSON.stringify(result));
console.log(JSON.stringify(result));
