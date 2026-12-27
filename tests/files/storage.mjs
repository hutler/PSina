// A19.1 + A19.5. Run via tests/files/ci.mjs so failures never expose filenames.
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdir,readFile,readdir,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {Readable} from 'node:stream';
import {backup,reconcile,restore} from '../../files/maintenance.mjs';
import {scan} from '../../files/scan.mjs';
import {transfers} from '../../files/shares.mjs';
import {openStore,sha256} from '../../files/store.mjs';
import {withFiles} from './database.mjs';
import {jpeg,largePNG,makePDF,png} from './fixtures.mjs';

const MiB = 1024**2;
let clock = Date.now();
const now = () => clock;
const allowed = async () => true;
const reject = (promise,code) => assert.rejects(promise,{message:code});
function put(store,data,options={}) {
  return store.upload({project:'tide',owner:'anna',name:'Обложка.png',mediaType:'image/png',
    stream:Readable.from([data]),size:data.length,idempotencyKey:randomUUID(),authorize:allowed,...options});
}
async function totals(pool,project) {
  const {rows:[row]} = await pool.query(`SELECT count(*) AS n,coalesce(sum(size),0) AS bytes
    FROM files.versions WHERE project=$1 AND purged_at IS NULL`,[project]);
  return [Number(row.n),Number(row.bytes)];
}
async function limits(lab,store) {
  const {pool,root} = lab;
  for (const sql of ['DELETE FROM files.events','TRUNCATE files.events',
    'UPDATE files.versions SET size=1','UPDATE files.versions SET storage_key=gen_random_uuid()',
    'UPDATE files.control SET verified=true','CREATE TABLE files.spare(id int)']) {
    await assert.rejects(pool.query(sql),{code:'42501'});
  }
  assert.equal((await pool.query('SELECT current_user')).rows[0].current_user,'files_app');
  assert.equal((await pool.query("SELECT to_regnamespace('psina') AS namespace")).rows[0].namespace,null);
  await reject(put(store,Buffer.alloc(0)),'invalid_request');
  await reject(put(store,png,{size:25*MiB+1}),'too_large');
  await reject(put(store,png,{size:png.length-1}),'too_large');
  await reject(put(store,png,{size:png.length+1}),'invalid_request');
  await reject(put(store,png,{name:'../../escape.png'}),'invalid_request');
  await reject(put(store,png,{mediaType:'text/html'}),'invalid_request');
  await reject(put(store,png,{authorize:async () => false}),'denied');
  let authorized = 0;
  await reject(put(store,png,{authorize:async () => ++authorized === 1}),'denied');
  async function* interrupted() { yield png.subarray(0,20); throw Error('disconnect'); }
  await reject(put(store,png,{stream:interrupted()}),'unavailable');
  assert.deepEqual(await totals(pool,'tide'),[0,0]);
  assert.deepEqual(await readdir(join(root,'1')),[]);

  const smallest = await put(store,Buffer.alloc(1));
  assert.equal(smallest.status,'rejected');
  await reject(store.read(smallest.id,0,1),'denied');
  const bound = await put(store,largePNG());
  assert.equal(bound.status,'ready');
  assert.equal(bound.size,25*MiB);
  await reject(store.read(bound.id,0,MiB+1),'invalid_request');
  const idempotencyKey = randomUUID();
  const first = await put(store,png,{idempotencyKey});
  assert.equal(first.status,'ready');
  assert.equal(first.sha256,sha256(png));
  assert.equal((await put(store,png,{idempotencyKey})).id,first.id);
  await reject(put(store,Buffer.alloc(png.length),{idempotencyKey}),'conflict');
  await reject(put(store,png,{idempotencyKey,name:'different.png'}),'conflict');
  const named = await store.rename(first.id,'anna','После проверки.png');
  assert.equal(named.sha256,first.sha256);
  assert.equal((await put(store,png,{idempotencyKey})).name,named.name);
  const next = await put(store,jpeg,{fileId:first.file_id,name:'b.jpg',mediaType:'image/jpeg'});
  assert.equal(next.status,'ready');
  assert.equal(next.file_id,first.file_id);
  assert.notEqual(next.id,first.id);
  await reject(put(store,png,{fileId:first.file_id,owner:'ilya'}),'denied');
  await reject(put(store,png,{fileId:first.file_id,project:'north'}),'denied');
  await reject(store.remove(first.id,'ilya'),'denied');
  const pdf = await makePDF();
  const doc = await put(store,pdf,{name:'proof.pdf',mediaType:'application/pdf'});
  assert.equal(doc.status,'ready');
  assert.deepEqual(await store.read(first.id,0,png.length),png);
  assert.deepEqual(await totals(pool,'tide'),[5,1+bound.size+png.length+jpeg.length+pdf.length]);
  const receipt = await store.remove(bound.id,'anna');
  assert.ok(receipt.receipt);
  assert.equal((await store.remove(bound.id,'anna')).receipt,receipt.receipt);
  await reject(store.read(bound.id,0,1),'denied');
  assert.deepEqual(await store.clean(),{purged:2,bytes:bound.size+1});
  assert.deepEqual(await store.clean(),{purged:0,bytes:0});
  assert.deepEqual(await totals(pool,'tide'),[3,png.length+jpeg.length+pdf.length]);
  for (const file of await readdir(join(root,'1'))) assert.match(file,/^[a-f0-9-]{36}$/);
}

async function compete(lab) {
  const policy = {version:2,ownerBytes:png.length,projectBytes:png.length*2};
  const project = 'river';
  let offline = true, scans = 0;
  const store = await openStore({...lab,now,policy,scan:async (...args) => {
    scans++;
    if (offline) throw Error('offline');
    return scan(...args);
  }});
  const started = Promise.withResolvers(), resume = Promise.withResolvers();
  async function* pending() {
    yield png.subarray(0,16);
    started.resolve();
    await resume.promise;
    yield png.subarray(16);
  }
  const first = put(store,png,{project,stream:pending()});
  try {
    await Promise.race([started.promise,first]);
    assert.deepEqual(await totals(lab.pool,project),[1,png.length]);
    await reject(put(store,png,{project}),'quota');
  } finally { resume.resolve(); }
  const row = await first;
  assert.equal(row.status,'quarantine');
  await reject(store.read(row.id,0,1),'denied');
  await reject(put(store,png,{project}),'quota');
  offline = false;
  const retries = await Promise.all([store.retry(row.id),store.retry(row.id)]);
  assert.ok(retries.every(r => r.status === 'ready' && r.id === row.id));
  assert.equal(scans,2);
  const competing = await Promise.allSettled(['vera','ilya'].map(owner => put(store,png,{owner,project})));
  assert.equal(competing.filter(r => r.status === 'fulfilled').length,1);
  assert.equal(competing.find(r => r.status === 'rejected').reason.code,'quota');
  assert.deepEqual(await totals(lab.pool,project),[2,2*png.length]);
  assert.equal((await lab.admin.query(`SELECT FROM files.events WHERE version_id=$1
    AND action='scan' AND policy_version=2 AND reason='ready'`,[row.id])).rowCount,1);

  const short = await openStore({...lab,now,scan,policy:{version:3,uploadMs:100}});
  async function* stalled() { yield png.subarray(0,8); await new Promise(() => {}); }
  await reject(put(short,png,{project:'fjord',stream:stalled()}),'unavailable');
  assert.deepEqual(await totals(lab.pool,'fjord'),[0,0]);
  // Check that an operator sweep also reclaims an abandoned reservation,
  // even when a client resumes sending bytes after that sweep.
  const gate = Promise.withResolvers(), finish = Promise.withResolvers();
  async function* paused() { gate.resolve(); await finish.promise; yield png; }
  const writing = put(store,png,{project:'fjord',stream:paused()});
  try {
    await Promise.race([gate.promise,writing]);
    clock += store.policy.uploadMs;
    assert.equal((await store.clean()).purged,1);
  } finally { finish.resolve(); }
  await assert.rejects(writing);
  assert.deepEqual(await totals(lab.pool,'fjord'),[0,0]);

  const changed = await openStore({...lab,now,scan:async data => { data[0] ^= 1; return 'ready'; }});
  await reject(put(changed,png,{project:'glacier'}),'integrity');
  assert.equal((await lab.admin.query("SELECT status FROM files.versions WHERE project='glacier'"))
    .rows[0].status,'quarantine');
  clock += store.policy.retentionMs;
  await store.clean();
  assert.deepEqual(await readdir(join(lab.root,'1')),[]);
}

async function recovery(lab,store) {
  const {root,epochFile,admin,pool} = lab;
  const archive = join(dirname(root),'snapshot'), keyFile = join(dirname(root),'backup-key');
  await mkdir(archive,{mode:0o700});
  await writeFile(keyFile,randomBytes(32),{mode:0o600,flag:'wx'});
  const config = {root,epochFile,admin,archive,keyFile,now};
  const project = 'sound';
  const base = await put(store,png,{project});
  const deleteLater = await put(store,png,{project});
  const generation = sha256('current membership');
  const person = actor => ({actor,check:async () => ({generation,expiresAt:clock+86400000})});
  const owner = person('anna'), ilya = person('ilya'), vera = person('vera');
  const transfersFor = current => transfers({store:current,project,now});
  const shares = transfersFor(store);
  const key = randomUUID();
  const first = await shares.create(owner,{file:base.id,recipient:'ilya'},key);
  const other = await shares.create(owner,{file:base.id,recipient:'vera'},randomUUID());
  await shares.authorize(ilya,first.id);
  assert.deepEqual(await totals(pool,project),[2,2*png.length]);
  const saved = await backup(config);
  assert.equal(saved.objects,2);
  clock += 1000;
  const withdrawnAt = clock;
  await shares.revoke(owner,first.id);
  await reject(shares.authorize(ilya,first.id),'denied');
  const deleted = await store.remove(deleteLater.id,'anna');
  assert.equal((await store.clean()).purged,1);
  assert.equal((await shares.authorize(vera,other.id)).version_id,base.id);
  assert.deepEqual(await store.read(base.id,0,png.length),png);
  const withdrawal = async () => Number((await admin.query(
    'SELECT revoked_at FROM files.withdrawals WHERE share_id=$1',[first.id])).rows[0].revoked_at);
  assert.equal(await withdrawal(),withdrawnAt);
  clock += 1000;
  const restored = await restore(config);
  assert.equal(restored.digest,saved.digest);
  assert.equal(restored.epoch,2);
  assert.equal(restored.verified,false);
  // The actual pre-revocation row is back, but neither an old nor a fresh
  // service instance can use it, even with working authorization upstream.
  assert.equal((await admin.query('SELECT revoked_at FROM files.shares WHERE id=$1',[first.id]))
    .rows[0].revoked_at,null);
  await reject(store.read(base.id,0,1),'unavailable');
  await reject(shares.authorize(ilya,first.id),'unavailable');
  await reject(openStore({...lab,scan,now}),'unavailable');
  await reject(reconcile({...config,policy:{ownerBytes:png.length}}),'quota');
  const {storage_key} = (await admin.query('SELECT storage_key FROM files.versions WHERE id=$1',[base.id])).rows[0];
  const file = join(root,String(restored.epoch),storage_key);
  const data = await readFile(file);
  assert.deepEqual(data,png);
  await writeFile(file,Buffer.alloc(data.length));
  await reject(reconcile(config),'integrity');
  await reject(openStore({...lab,scan,now}),'unavailable');
  await writeFile(file,data);
  const checked = await reconcile(config);
  assert.deepEqual(checked,{epoch:2,verified:true,objects:2,bytes:2*png.length,revoked:2});
  assert.deepEqual(await readdir(join(root,'1')),[]);
  assert.equal(await withdrawal(),withdrawnAt);
  await reject(store.epoch(),'unavailable');
  const fresh = await openStore({...lab,scan,now});
  const renewed = transfersFor(fresh);
  await reject(renewed.authorize(ilya,first.id),'denied');
  await reject(renewed.authorize(vera,other.id),'denied');
  await reject(renewed.create(owner,{file:base.id,recipient:'ilya'},key),'denied');
  assert.equal((await fresh.remove(deleteLater.id,'anna')).receipt,deleted.receipt);
  assert.equal(await fresh.get(deleteLater.id),null);
  assert.equal((await fresh.clean()).purged,1);
  const replacement = await renewed.create(owner,{file:base.id,recipient:'ilya'},randomUUID());
  assert.notEqual(replacement.id,first.id);
  assert.equal((await renewed.authorize(ilya,replacement.id)).sha256,base.sha256);
  const second = await renewed.create(owner,{file:base.id,recipient:'vera'},randomUUID());
  await renewed.revoke(owner,replacement.id);
  assert.deepEqual(await fresh.clean(),{purged:0,bytes:0});
  assert.equal((await renewed.authorize(vera,second.id)).version_id,base.id);
  assert.deepEqual(await totals(pool,project),[1,png.length]);
  const next = await put(fresh,jpeg,{project,fileId:base.file_id,mediaType:'image/jpeg'});
  assert.equal((await renewed.authorize(vera,second.id)).version_id,base.id);
  assert.deepEqual(await fresh.read(base.id,0,png.length),png);
  await fresh.remove(next.id,'anna');
  assert.equal((await fresh.clean()).bytes,jpeg.length);
  clock = base.expires_at-1;
  const final = await renewed.create(owner,{file:base.id,recipient:'ilya'},randomUUID());
  assert.equal((await renewed.authorize(ilya,final.id)).version_id,base.id);
  assert.deepEqual(await fresh.read(base.id,0,png.length),png);
  clock++;
  await reject(renewed.authorize(ilya,final.id),'denied');
  await reject(fresh.read(base.id,0,png.length),'denied');
  assert.equal(await fresh.get(base.id),null);
  assert.deepEqual(await fresh.clean(),{purged:1,bytes:png.length});
  assert.deepEqual(await totals(pool,project),[0,0]);
  assert.deepEqual(await readdir(join(root,'2')),[]);
  assert.equal(await withdrawal(),withdrawnAt);
  return checked;
}

const recoveryEvidence = await withFiles(async lab => {
  const store = await openStore({...lab,scan,now});
  await limits(lab,store);
  await compete(lab);
  return await recovery(lab,store);
});
const dir = join(process.env.RUNNER_TEMP,'a19');
await mkdir(dir,{recursive:true});
const result = {commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,
  separateRole:true,formats:3,limit:25*MiB,quotaWinners:1,interrupted:true,duplicateBytesChecked:true,
  quarantine:true,fenced:true,corruptionDetected:true,verified:recoveryEvidence,
  priorGrantsClosed:true,withdrawalPreserved:true,expiryBoundary:true,purged:true};
await writeFile(join(dir,'storage.json'),JSON.stringify(result));
console.log(result);
