// A20.1–4 over five live, independently pinned HTTPS endpoints. Synthetic
// product policies isolate transport behaviour from the native adapter suite.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash,X509Certificate} from 'node:crypto';
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {request} from 'node:https';
import {join,resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as delay} from 'node:timers/promises';
import {types,removed} from '../../activity/contract.mjs';
import {createJournal,createOutbox} from '../../activity/journal.mjs';
import {createPortal} from '../../activity/portal.mjs';
import {startConsumer} from '../../activity/runtime.mjs';
import {listenSource,remoteSource} from '../../activity/transport.mjs';

const host = '127.0.0.1', studio = 'lab', project = 'tide';
const root = mkdtempSync(join(process.env.RUNNER_TEMP,'activity-mtls-'));
const executable = resolve('target/debug/examples/lab-cert'+(process.platform==='win32'?'.exe':''));
const digest = data => createHash('sha256').update(data).digest('hex');
const fingerprint = cert => digest(new X509Certificate(cert).raw);
const sources = Object.keys(types);
const services = [], connections = [];
const start = Date.now()-60000;
const db = name => {
  const handle = new DatabaseSync(join(root,name+'.db'));
  connections.push(handle);
  return handle;
};
const context = person => ({studio,project,person,session:person+'-session',
  installations:sources.map(source => source+'-a'),live:()=>true});
const anna = context('anna'), ilya = context('ilya');

async function startService(source) {
  const dir = join(root,source);
  execFileSync(executable,[dir],{stdio:'ignore',timeout:30000,windowsHide:true});
  const read = name => readFileSync(join(dir,name+'.pem'));
  const binding = {source,studio,project,installation:source+'-a'};
  const data = db(source);
  data.exec('CREATE TABLE objects(id TEXT PRIMARY KEY, actor TEXT, event TEXT NOT NULL) STRICT');
  const current = data.prepare('SELECT actor,event FROM objects WHERE id=?');
  const save = data.prepare('INSERT OR REPLACE INTO objects VALUES(?,?,?)');
  const outbox = createOutbox(data,{limit:80});
  const feed = {binding,relay:async()=>0};
  let generation = 1;
  function permits(person,event) {
    const row = current.get(event.object_id);
    return row?.actor === person && row.event === JSON.stringify(event);
  }
  const product = {
    generation:() => generation,
    async resolve({person,events}) {
      return events.filter(e => permits(person,e)).map(e => e.event_id);
    },
    async view({person,event}) {
      return permits(person,event) ? {type:event.object_type} : null;
    }
  };
  const cert = read('cert'), client = read('a-cert');
  const server = {feed,product,outbox,host,cert,key:read('key'),ca:read('adapter-ca'),
    clientFingerprint:fingerprint(client)};
  let listener = await listenSource({...server,port:0});
  const port = listener.port;
  const options = {origin:'https://'+host+':'+port,binding,cert:client,key:read('a-key'),
    ca:read('ca'),serverFingerprint:fingerprint(cert)};
  const remote = remoteSource(options);
  const close = async () => { if (listener) await listener.close(); listener = null; };
  const restart = async () => { listener = await listenSource({...server,port}); };

  function put(changes) {
    const sequence = outbox.status(binding).sequence;
    const type = types[source];
    const events = changes.map(([object_id,actor,version=1],index) => ({
      schema_major:1,event_id:'event-'+(sequence+index+1),installation_id:binding.installation,
      project_id:project,stream_id:'main',sequence:sequence+index+1,object_type:type,object_id,
      object_version:version,kind:type+'.'+(actor?'created':'revoked'),
      occurred_at:new Date(start+sources.indexOf(source)*1000+sequence+index).toISOString()
    }));
    outbox.commit(binding,events,(_,fresh) => {
      for (const e of fresh) save.run(e.object_id,removed(e)?null:changes[e.sequence-sequence-1][1],JSON.stringify(e));
    });
  }
  const service = {binding,source,options,read,outbox,remote,put,close,restart,change:()=>generation++};
  services.push(service);
  // Identical event and object IDs across installations must stay separate.
  put([['common','anna'],['hidden-marker','ilya']]);
  return service;
}

async function raw(service,op,payload,overrides={}) {
  const {options,binding} = service;
  return new Promise((ok,fail) => {
    const req = request(options.origin+'/activity/v1',{method:'POST',agent:false,minVersion:'TLSv1.3',
      rejectUnauthorized:true,cert:options.cert,key:options.key,ca:options.ca,signal:AbortSignal.timeout(5000),
      headers:{'Content-Type':'application/json'},...overrides},res => {
      const parts = [];
      res.on('data',part=>parts.push(part)).on('error',fail).on('end',()=>{
        try { ok({status:res.statusCode,body:JSON.parse(Buffer.concat(parts))}); }
        catch { fail(Error('reply')); }
      });
    });
    req.on('error',fail);
    req.end(JSON.stringify({op,scope:binding,payload}));
  });
}
async function deny(promise) {
  const reply = await promise;
  assert.equal(reply.status,403);
  assert.deepEqual(reply.body,{});
}
async function trust(service,journal) {
  const {options,binding,read} = service;
  // Same CA and subject as the intended client, different private key.
  await deny(raw(service,'poll',{}, {cert:read('b-cert'),key:read('b-key')}));
  await assert.rejects(raw(service,'poll',{}, {cert:undefined,key:undefined}));
  for (const changes of [{serverFingerprint:fingerprint(read('next-cert'))},
    {binding:{...binding,installation:'unrelated'}},{binding:{...binding,project:'north'}},
    {binding:{...binding,studio:'other'}}]) {
    const invalid = remoteSource({...options,...changes});
    try { await assert.rejects(invalid.pull(journal)); }
    finally { invalid.close(); }
  }
  const events = journal.list(binding);
  const session = digest('authorized-session');
  const tuple = {person:'anna',session,operation:'read'};
  const challenge = async () => {
    const response = await raw(service,'challenge',{...tuple,batch:digest(JSON.stringify(events))});
    assert.equal(response.status,200);
    return {...tuple,events,id:response.body.id};
  };
  const ticket = await challenge();
  const first = await raw(service,'resolve',ticket);
  assert.equal(first.status,200);
  assert.deepEqual(first.body,['event-1']);
  await deny(raw(service,'resolve',ticket));
  for (const delta of [{person:'ilya'},{session:digest('different')},{operation:'open'},
    {events:events.slice(0,1)}]) {
    const issued = await challenge();
    await deny(raw(service,'resolve',{...issued,...delta}));
    await deny(raw(service,'resolve',issued));
  }
  const pending = await challenge();
  service.change();
  await deny(raw(service,'resolve',pending));
  const expired = await challenge();
  const until = Date.now()+30050;
  return async () => {
    await delay(Math.max(0,until-Date.now()));
    await deny(raw(service,'resolve',expired));
  };
}

async function verify(portal,journal,actor,visible,object='common') {
  const ctx = typeof actor === 'string' ? context(actor) : actor;
  const page = await portal.page(ctx);
  assert.deepEqual(page.counts,Object.fromEntries(visible.map(name=>[name,1])));
  assert.equal(page.total,visible.length);
  assert.equal(page.next,null);
  assert.equal(page.items.length,visible.length);
  assert.equal(new Set(page.items.map(row => row.id)).size,visible.length);
  for (const name of visible) {
    const {binding} = services.find(s => s.source === name);
    const id = typeof object === 'string' ? object : object(name);
    const event = journal.list(binding).find(e => e.object_id === id);
    const item = page.items.find(row => row.source === name);
    assert.deepEqual(item,{id:portal.cardId(ctx,binding,event),source:name,occurred_at:event.occurred_at});
  }
  assert.ok(!JSON.stringify(page).includes('hidden-marker'));
  return page;
}

async function run() {
  const journal = createJournal(db('consumer'));
  for (const source of sources) await startService(source);
  const files = services.find(s => s.source === 'files'), shnir = services.find(s => s.source === 'shnir');
  const portal = createPortal({journal,sources:services.map(s => s.remote)});
  // Intentionally drop the first durable receipt, then fetch the same batch.
  const polled = await raw(files,'poll',{});
  assert.equal(polled.status,200);
  assert.equal(journal.accept(files.binding,polled.body.events).sequence,2);
  assert.equal(files.outbox.status(files.binding).pending,2);
  for (const service of services) {
    const result = await service.remote.pull(journal);
    assert.equal(result.pending,0);
    assert.equal(await service.remote.pull(journal),null);
    assert.equal(journal.list(service.binding).length,2);
  }
  // All queues have been acknowledged. A fresh consumer has no incremental
  // events to replay and must request a complete snapshot of each source.
  const cleanDb = db('runtime');
  const consumer = startConsumer({db:cleanDb,studio,sources:services.map(s => remoteSource(s.options))});
  try {
    await consumer.poll();
    assert.equal(cleanDb.prepare('SELECT count(*) AS n FROM activity_frontier WHERE value IS NOT NULL').get().n,10);
    await verify(consumer,journal,anna,sources);
    await verify(consumer,journal,ilya,sources,'hidden-marker');
  } finally { await consumer.close(); }
  const checkExpiry = await trust(files,journal);
  const visible = await verify(portal,journal,anna,sources);
  await verify(portal,journal,ilya,sources,'hidden-marker');
  await verify(portal,journal,'manager',[]);
  await verify(portal,journal,{...anna,project:'north'},[]);
  await verify(portal,journal,{...anna,installations:[files.binding.installation]},['files']);
  for (const item of visible.items) {
    const installation = item.source+'-a';
    const result = await portal.open(anna,item.id);
    assert.deepEqual(result,item.source === 'files' ? {installation,path:'/shares/common'} :
      {installation,view:{type:types[item.source]}});
    await assert.rejects(portal.open(ilya,item.id));
    await assert.rejects(portal.open({...anna,session:'new-session'},item.id));
    const filtered = await portal.page(anna,{source:item.source});
    assert.equal(filtered.total,1);
    assert.deepEqual(filtered.items,[item]);
  }
  const page1 = await portal.page(anna,{limit:2});
  const page2 = await portal.page(anna,{limit:2,cursor:page1.next});
  assert.deepEqual([...page1.items,...page2.items],visible.items.slice(0,4));
  const repeated = await portal.page(anna,{limit:2,cursor:page1.next});
  assert.deepEqual(repeated.items,page2.items);
  assert.deepEqual(repeated.counts,page2.counts);
  await assert.rejects(portal.page(ilya,{limit:2,cursor:page2.next}));

  // A fresh consumer misses the previously acknowledged prefix. A new
  // position over mTLS fences the gap, the next poll repairs it by snapshot.
  const late = createJournal(db('late'));
  files.put([['hidden-marker',null,2]]);
  assert.equal((await files.remote.pull(late)).reconcile,true);
  assert.deepEqual(late.list(files.binding),[]);
  assert.equal((await files.remote.pull(late)).reconcile,false);
  assert.deepEqual(late.list(files.binding).map(e => e.object_id),['common']);
  await files.remote.pull(journal,true);
  assert.deepEqual(await portal.page(anna),visible);
  await verify(portal,journal,ilya,sources.filter(s => s !== 'files'),'hidden-marker');

  // Authority changes before relay. A previously computed link cannot be used.
  const file = visible.items.find(row => row.source === 'files');
  files.put([['common',null,2]]);
  await assert.rejects(portal.open(anna,file.id));
  const rest = sources.filter(s => s !== 'files');
  await verify(portal,journal,anna,rest);
  await files.remote.pull(journal);
  assert.deepEqual(journal.list(files.binding),[]);

  const old = visible.items.find(row => row.source === 'shnir');
  const cursor = (await portal.page(anna,{limit:2})).next;
  await shnir.close();
  await assert.rejects(shnir.remote.pull(journal));
  await verify(portal,journal,anna,rest.filter(s => s !== 'shnir'));
  await assert.rejects(portal.open(anna,old.id));
  await assert.rejects(portal.page(anna,{limit:2,cursor}));
  shnir.put([['common',null,2],['replacement','anna']]);
  for (let group=0;group<2;group++)
    shnir.put(Array.from({length:100},(_,i) => ['hidden-marker-'+group+'-'+i,'nobody']));
  assert.equal(shnir.outbox.status(shnir.binding).reconcile,true);
  assert.equal(shnir.outbox.snapshot(shnir.binding).rows.length,203);
  await shnir.restart();
  const recovered = await shnir.remote.pull(journal);
  assert.deepEqual([recovered.sequence,recovered.pending,recovered.reconcile],[204,0,false]);
  assert.equal(journal.list(shnir.binding).length,202);
  await verify(portal,journal,anna,rest,name => name === 'shnir' ? 'replacement' : 'common');
  await assert.rejects(portal.open(anna,old.id));
  assert.equal(await shnir.remote.pull(journal),null);
  await checkExpiry();
}

try {
  await run();
  const dir = join(process.env.RUNNER_TEMP,'a20');
  mkdirSync(dir,{recursive:true});
  const result = {commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,
    liveSources:services.length,mtls:true,wrongClientDenied:true,wrongServerDenied:true,
    bindingDenied:true,oneUse:true,expiredDenied:true,generationDenied:true,roles:3,
    opened:5,lostReceipt:true,freshConsumer:true,gapRecovered:true,disconnected:true,snapshotPages:3,staleCards:0};
  writeFileSync(join(dir,'transport.json'),JSON.stringify(result));
  console.log(JSON.stringify(result));
} finally {
  for (const s of services) s.remote.close();
  await Promise.all(services.map(s => s.close()));
  for (const handle of connections) handle.close();
  rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:200});
}
