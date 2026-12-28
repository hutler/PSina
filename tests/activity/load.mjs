// F20. Real SQLite commits and loopback HTTP through the portal. The five
// products are represented by deterministic in-process visibility policies;
// adapter integration has separate tests, not fabricated end-to-end timings.
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as sleep} from 'node:timers/promises';
import {isDeepStrictEqual} from 'node:util';
import {types} from '../../activity/contract.mjs';
import {createOutbox,createJournal} from '../../activity/journal.mjs';
import {createPortal} from '../../activity/portal.mjs';

const pilot = process.argv[2]==='--a22' && typeof process.send==='function';
const quick = process.env.ACTIVITY_QUICK === '1';
const durations = pilot && process.argv[3]==='duration' ? {warm:300,online:1800,offline:2} :
  pilot && process.argv[3]==='wal' ? {warm:300,online:330,offline:2} :
  pilot ? {warm:5,online:20,offline:2} :
  quick ? {warm:2,online:10,offline:2} : {warm:120,online:600,offline:120};
const rate = 10, interval = 1000/rate, seeded = 10000;
const projects = ['tide','north'], names = Object.keys(types);
const studio = 'lab';
const installations = names.map(name => name+'-a');
const customers = Array.from({length:100},(_,id) => ({
  studio,project:projects[id%2],person:'user-'+id,session:'session-'+id,
  installations,live:()=>true
}));
const channels = names.flatMap((source,index) => projects.map(project => ({
  binding:{studio,installation:installations[index],source,project},all:[],permissions:new Map()
})));
const oracle = customers.map(() => []);
const offlineEvents = [];
const requests = new Map(), events = [], samples = [];
const counters = {duplicates:0,wrongCards:0,wrongCounts:0,wrongScope:0,missing:0,errors:0,timeouts:0};
const report = {commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,
  profile:pilot ? 'A22-diagnostic' : quick ? 'smoke' : 'F20',transport:'loopback-http',policies:'in-process',
  seeded,projects:projects.length,sources:names.length,users:customers.length,requestsPerSec:rate,eventsPerSec:rate,
  durations,phases:{},counters,passed:false};
const out = pilot ? join(process.env.RUNNER_TEMP,'a22-load','activity') : join(process.env.RUNNER_TEMP,'a20-load');
mkdirSync(out,{recursive:true});
const temp = mkdtempSync(join(process.env.RUNNER_TEMP,'activity-load-'));
const time = () => performance.now();
const round = value => value == null ? '' : Number(value.toFixed(3));
const p95 = values => values.slice().sort((a,b) => a-b)[Math.ceil(0.95*values.length)-1];
const byTime = (a,b) => b.ts-a.ts;
const need = (ok,reason) => { if (!ok) throw Error(reason); };
let src, dst, source, journal, portal, server, origin, outage = false;
let stamp = Date.now()-seeded-1000, ordinal = 0, requestNumber = 0, started = 0;
const routes = new Map(customers.map((ctx,index) => [ctx.person,index]));

function make(channel,user,tier,initial=false) {
  const b = channel.binding;
  const sequence = channel.all.length+1;
  stamp = initial ? stamp+1 : Math.max(stamp+1,Date.now());
  const e = {schema_major:1,installation_id:b.installation,project_id:b.project,
    event_id:'e-'+(++ordinal),stream_id:b.project+'-1',sequence,
    object_type:types[b.source],object_id:'object-'+ordinal,object_version:1,
    kind:types[b.source]+'.created',occurred_at:new Date(stamp).toISOString()};
  const entry = {b,e,ts:stamp};
  channel.all.push(e);
  channel.permissions.set(e.object_id,{user,tier});
  // Independent expected membership sets. 10 people in a project team.
  if (tier === 'private') oracle[user].push(entry);
  else if (tier === 'team') {
    for (let n=user%10;n<customers.length;n+=10) oracle[n].push(entry);
  } else if (tier === 'project') {
    for (let n=user%2;n<customers.length;n+=2) oracle[n].push(entry);
  }
  return entry;
}

function prepare() {
  src = new DatabaseSync(join(temp,'outbox.db'));
  dst = new DatabaseSync(join(temp,'journal.db'));
  source = createOutbox(src);
  journal = createJournal(dst);
  const sources = channels.map(channel => ({
    binding:channel.binding,
    async resolve({binding,person,events:batch,operation,signal}) {
      const user = routes.get(person);
      if (binding.project !== customers[user]?.project || operation !== 'read' || batch.length > 100) {
        counters.wrongScope++;
        throw Error('scope');
      }
      if (outage && binding.source === 'shnir') {
        // Simulate silence, not a fast error. The portal must enforce its own deadline.
        counters.timeouts++;
        await new Promise((_,reject) => signal.addEventListener('abort',() => reject(Error('offline')),{once:true}));
      }
      const result = [];
      for (const e of batch) {
        const rule = channel.permissions.get(e.object_id);
        if (!rule || e.project_id !== binding.project || e.installation_id !== binding.installation) {
          counters.wrongScope++;
          throw Error('scope');
        }
        if (rule.tier === 'project' || (rule.tier === 'team' && rule.user%10 === user%10)
            || (rule.tier === 'private' && user === rule.user)) result.push(e.event_id);
      }
      return result;
    }
  }));
  portal = createPortal({journal,sources});
  for (let i=0;i<seeded;i++) {
    const channel = channels[i%channels.length], index = Math.floor(i/channels.length);
    const user = (index%50)*2+i%2;
    make(channel,user,['private','project','hidden','team'][index%4],true);
  }
  for (const {binding,all} of channels) {
    for (let i=0;i<all.length;i+=100) {
      source.commit(binding,all.slice(i,i+100));
      const state = source.flush(binding,journal);
      need(!state.reconcile && state.pending === 0,'seed');
    }
    need(journal.list(binding).length === all.length,'initial_count');
  }
  need(ordinal === seeded && names.length === 5,'profile');
}

// Snapshot the expected audience at HTTP handler entry, independently of
// the SQLite journal, its cursor/cache and the source's resolve replies.
function expected(job) {
  const {user,query,offset} = job;
  const ctx = customers[user];
  const refs = oracle[user].filter(({b}) => !(outage && b.source === 'shnir'));
  const counts = {};
  for (const {b} of refs) counts[b.source] = (counts[b.source] ?? 0)+1;
  const filtered = query.source ? refs.filter(({b}) => b.source === query.source) : refs;
  const page = filtered.sort(byTime).slice(offset,offset+(query.limit ?? 20));
  return {counts,total:filtered.length,more:offset+page.length < filtered.length,
    items:page.map(({b,e}) => ({source:b.source,id:portal.cardId(ctx,b,e),occurred_at:e.occurred_at}))};
}

async function startHTTP() {
  server = createServer(async (req,res) => {
    const job = requests.get(req.url);
    if (!job || req.method !== 'GET') return res.writeHead(404).end();
    try {
      const result = portal.page(customers[job.user],job.query);
      job.oracle = expected(job);
      const page = await result;
      res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store'});
      res.end(JSON.stringify(page));
    } catch { res.writeHead(503).end(); }
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  origin = 'http://127.0.0.1:'+server.address().port;
}

async function request(user,query={},offset=0) {
  const job = {user,query,offset};
  const route = '/activity/'+(++requestNumber);
  requests.set(route,job);
  const begin = time();
  try {
    const response = await fetch(origin+route,{redirect:'error',signal:AbortSignal.timeout(10000)});
    need(response.status === 200,'http');
    const page = await response.json();
    const end = time();
    const ref = job.oracle;
    need(Object.keys(page).sort().join(',') === 'counts,items,next,total','projection');
    if (!isDeepStrictEqual(page.counts,ref.counts) || page.total !== ref.total ||
        (ref.more ? !/^[A-Za-z0-9_-]{43}$/.test(page.next) : page.next !== null)) counters.wrongCounts++;
    if (!isDeepStrictEqual(page.items,ref.items)) counters.wrongCards++;
    if (new Set(page.items.map(row => row.id)).size !== page.items.length) counters.duplicates++;
    return {page,latency:end-begin,end};
  } finally { requests.delete(route); }
}

async function issue(phase,index,target) {
  const n = events.length;
  const user = n%customers.length;
  const channel = channels[2*((Math.floor(n/2)+Math.floor(n/100))%names.length)+n%2];
  const lag = time()-target;
  const entry = make(channel,user,['private','team','project'][n%3]);
  const {b,e} = entry;
  const queued = phase === 'offline' && b.source === 'shnir';
  source.commit(b,[e]);
  const committed = time();
  const event = {phase,index,user,entry,queued,lag,at:committed-started,committed};
  events.push(event);
  const sample = {phase,index,queued,ok:false};
  samples.push(sample);
  if (queued) offlineEvents.push(event);
  else source.flush(b,journal);
  const {page,latency,end} = await request(user);
  sample.page = latency;
  sample.ok = true;
  if (!queued) {
    const id = portal.cardId(customers[user],b,e);
    if (page.items.some(item => item.id === id)) event.visible = end-committed;
    else counters.missing++;
  }
}

async function window(phase,seconds) {
  outage = phase === 'offline';
  const jobs = [];
  const wallStart=Date.now();
  const begin = time();
  const cpu = process.cpuUsage();
  let peakRss = process.memoryUsage.rss();
  for (let i=0;i<rate*seconds;i++) {
    const target = begin+i*interval;
    const wait = target-time();
    if (wait > 0) await sleep(wait);
    // Open-loop pacing: keep issuing requests while a failed source times out.
    jobs.push(issue(phase,i,target).catch(() => { counters.errors++; }));
    peakRss = Math.max(peakRss,process.memoryUsage.rss());
  }
  const elapsed = time()-begin;
  if (elapsed < seconds*1000) await sleep(seconds*1000-elapsed);
  await Promise.all(jobs);
  const used = process.cpuUsage(cpu);
  const cpuMs = (used.user+used.system)/1000;
  const elapsedMs = time()-begin;
  const reads = samples.filter(row => row.phase === phase && row.ok).map(row => row.page);
  const writes = events.filter(row => row.phase === phase);
  const visible = writes.filter(row => !row.queued && row.visible !== undefined).map(row => row.visible);
  const behind = writes.filter(row => row.queued).length;
  const page = p95(reads), event = p95(visible), lag = p95(writes.map(row => row.lag));
  report.phases[phase] = {wallStart,requests:reads.length,events:writes.length,visible:visible.length,
    queued:behind,elapsedMs:round(elapsedMs),p95PageMs:round(page),p95EventMs:round(event),p95LagMs:round(lag),
    resources:{cpuMs:round(cpuMs),meanCpuCores:round(cpuMs/elapsedMs),peakSampledRssBytes:peakRss,
      heapUsedBytes:process.memoryUsage().heapUsed}};
  console.log(JSON.stringify({phase,...report.phases[phase]}));
  need(reads.length === rate*seconds && writes.length === reads.length && visible.length+behind === writes.length,
    'throughput');
  const timely=page <= 2000 && event <= 10000 && lag < interval && elapsed < seconds*1000+1000;
  if(pilot)report.phases[phase].timely=timely;
  else need(timely,'latency');
  if (outage) need(behind === rate*seconds/5 && counters.timeouts === reads.length,'outage');
}

async function recover() {
  // Start the deadline after stopping both load generators and reconnecting.
  const begin = time();
  outage = false;
  let checked = 0;
  for (const {binding,all} of channels) {
    const state = source.sync(binding,journal);
    need(state.pending === 0 && !state.reconcile && state.sequence === all.length,'remaining');
    const rows = journal.list(binding);
    need(rows.length === all.length && !journal.issues(binding).length,'recovery_count');
    const ids = new Set();
    for (const e of rows) {
      need(isDeepStrictEqual(e,all[e.sequence-1]) && !ids.has(e.event_id),'recovery_event');
      ids.add(e.event_id);
      checked++;
    }
  }
  need(checked === seeded+events.length,'recovery_total');
  const synced = time()-begin;
  let confirmed = 0;
  for (let user=0;user<customers.length;user++) {
    await request(user);
    const waiting = new Map(offlineEvents.filter(event => event.user === user)
      .map(event => [portal.cardId(customers[user],event.entry.b,event.entry.e),event]));
    let cursor,offset=0;
    while (waiting.size) {
      const {page,end} = await request(user,{source:'shnir',limit:50,cursor},offset);
      for (const row of page.items) {
        const event = waiting.get(row.id);
        if (event) {
          event.visible = end-event.committed;
          waiting.delete(row.id);
          confirmed++;
        }
      }
      if (!page.next) break;
      cursor = page.next;
      offset += page.items.length;
      need(offset <= seeded+events.length && time()-begin <= 60000,'recovery_timeout');
    }
    need(!waiting.size,'missing_after_return');
  }
  const elapsed = time()-begin;
  report.recovery = {checked,confirmed,users:customers.length,syncMs:round(synced),verifiedMs:round(elapsed)};
  need(confirmed === offlineEvents.length && elapsed <= 60000,'recovery');
}

function csv(name,columns,lines) {
  writeFileSync(join(out,name+'.csv'),[columns,...lines.map(row => row.join(','))].join('\n')+'\n');
}
try {
  prepare();
  await startHTTP();
  if(pilot){
    const go=once(process,'message',{signal:AbortSignal.timeout(120000)});
    process.send('ready');
    need((await go)[0]==='start','invalid_start');
  }
  started = time();
  for (const [phase,seconds] of Object.entries(durations)) await window(phase,seconds);
  await recover();
  need(Object.entries(counters).every(([key,count]) => key === 'timeouts' || count === 0),'incorrect_result');
  report.passed = true;
} catch (error) {
  report.failure = /^[a-z_]{1,32}$/.test(error.message) ? error.message : 'load_failed';
  process.exitCode = 1;
} finally {
  if (server?.listening) {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
  if (src?.isOpen) src.close();
  if (dst?.isOpen) dst.close();
  const {userCPUTime,systemCPUTime,maxRSS} = process.resourceUsage();
  report.resources = {userCpuUs:userCPUTime,systemCpuUs:systemCPUTime,peakRssKiB:maxRSS};
  rmSync(temp,{recursive:true,force:true,maxRetries:5,retryDelay:200});
  csv('requests','phase,sample,disconnected_product,success,http_ms',
    samples.map(s => [s.phase,s.index,Number(s.queued),Number(s.ok),round(s.page)]));
  csv('events','phase,sample,committed_ms,dispatch_lag_ms,offline_queue,commit_to_visible_ms',
    events.map(e => [e.phase,e.index,round(e.at),round(e.lag),Number(e.queued),round(e.visible)]));
  writeFileSync(join(out,'report.json'),JSON.stringify(report,null,2));
  console.log(JSON.stringify(report));
}
