// Independent, offline analysis of fixed 300 + 330 s T227 diagnostics.
// No producer imports. Sample times refer to observations, not the instant an
// individual backend committed. A second with no disk sample has no write mean.
const span=630,ms=1000;
const valid=(ok,stage)=>{if(!ok)throw Error(stage);};
const finite=v=>Number.isFinite(v) && v>=0;
const integer=v=>Number.isSafeInteger(v) && v>=0;
const round=n=>Math.round(n*1000)/1000;
const total=(rows,key)=>rows.reduce((n,r)=>n+r[key],0);
const peak=(rows,key)=>rows.reduce((n,r)=>Math.max(n,r[key]??0),0);
const ratio=(sum,n)=>n?round(sum/n):null;
function p95(values){
  const v=values.filter(finite).sort((a,b)=>a-b);
  return v.length?round(v[Math.ceil(v.length*.95)-1]):null;
}
function coverage(rows,start,limit){
  valid(Array.isArray(rows) && rows.length>=2,'coverage');
  let last=start,gap=0;
  for(const [i,r] of rows.entries()){
    valid(integer(r.at) && (!i || r.at>=rows[i-1].at),'order');
    if(r.at<start || r.at>=start+span*ms)continue;
    gap=Math.max(gap,r.at-last);
    last=r.at;
  }
  gap=Math.max(gap,start+span*ms-last);
  valid(gap<=limit,'coverage');
  return gap;
}
function summarize(rows){
  const duration=rows.length;
  const writes=total(rows,'walWrites'),syncs=total(rows,'walSyncs');
  const volume=total(rows,'volumeWrites');
  return {duration,errors:total(rows,'errors'),decisionsFailed:total(rows,'decisionsFailed'),
    p95OfSecondMaxMs:p95(rows.map(x=>x.maxMs)),maxMs:peak(rows,'maxMs'),maxDispatchMs:peak(rows,'dispatchMs'),
    walWrites:writes,walSyncs:syncs,walWriteMs:round(total(rows,'walWriteMs')),walSyncMs:round(total(rows,'walSyncMs')),
    meanWalWriteMs:ratio(total(rows,'walWriteMs'),writes),meanWalSyncMs:ratio(total(rows,'walSyncMs'),syncs),
    walBytes:total(rows,'walBytes'),walFpi:total(rows,'walFullPageImages'),walBuffersFull:total(rows,'walBuffersFull'),
    waitTicks:total(rows,'ticks'),writeTicks:total(rows,'writeTicks'),syncTicks:total(rows,'syncTicks'),
    walLockTicks:total(rows,'walLockTicks'),adapterBlockedTicks:total(rows,'adapterBlockedTicks'),
    ioAndBlockedTicks:total(rows,'ioAndBlockedTicks'),peakAdapterMs:peak(rows,'adapterMs'),
    adapterWriteTicks:total(rows,'adapterWriteTicks'),writerLockTicks:total(rows,'writerLockTicks'),
    volumeWrites:volume,volumeWriteMs:ratio(total(rows,'volumeTime'),volume),
    p95VolumeMs:p95(rows.map(r=>r.volumeMs)),peakWriteQueue:volume?peak(rows,'writeQueue'):null,
    secondsWithVolumeSample:rows.filter(r=>r.volumeSamples).length};
}

// Client-side concurrency is a proxy, not the listener's semaphore. One
// request per new connection. Only count decisions, never browser logins.
// Compare the previous 32 scheduled arrivals (640 ms) to the 32-slot cap.
function pressure(samples,waits,start){
  const decisions=samples.filter(s=>s.kind==='decision').sort((a,b)=>a.index-b.index);
  const group=()=>({count:0,atLeast32:0,atLeast30:0,priorWrite:0,priorWriterLock:0,overlapPoolWait:0,
    priorBlocked:0,priorObserved:0,inFlight:[],ms:[]});
  const groups={ok:group(),noResponse:group(),otherFailure:group()};
  // blockedbyadapter includes all RPCs. Require exactly four locked
  // backends, all four in the tagged adapter pool. This is a sampled
  // coincidence, not a per-request wait graph or a PostgreSQL SQLSTATE.
  const pool=waits.filter(w=>w.adapter===4 && w.tagged===4 && w.waitingadapter===4 &&
    w.locked===4 && w.blockedbyadapter===4);
  const forbidden=[];
  let first=0;
  let ends=[],cursor=0;
  for(const [index,s] of decisions.entries()){
    const t=s.atMs;
    valid(!index || t>=decisions[index-1].atMs,'samples');
    ends=ends.filter(end=>end>t);
    const g=s.ok?groups.ok:s.status===0?groups.noResponse:groups.otherFailure;
    while(first<pool.length && pool[first].at-start<t)first++;
    let end=first;
    while(end<pool.length && pool[end].at-start<t+s.latencyMs)end++;
    if(end>first)g.overlapPoolWait++;
    if(s.status===403)forbidden.push({index:s.index,startMs:round(t),endMs:round(t+s.latencyMs),
      poolWaitTicks:end-first});
    g.count++;
    g.inFlight.push(ends.length);
    g.ms.push(s.latencyMs);
    if(ends.length>=30)g.atLeast30++;
    if(ends.length>=32)g.atLeast32++;
    while(cursor<waits.length && waits[cursor].at<start+t-640)cursor++;
    let write=false,lock=false,blocked=false,observed=false;
    for(let i=cursor;i<waits.length && waits[i].at<start+t;i++){
      observed=true;
      write||=!!waits[i].walwriteio;
      lock||=!!waits[i].walwritelock;
      blocked||=!!waits[i].waitingadapter;
    }
    if(observed)g.priorObserved++;
    if(write)g.priorWrite++;
    if(lock)g.priorWriterLock++;
    if(blocked)g.priorBlocked++;
    ends.push(t+s.latencyMs);
  }
  for(const g of Object.values(groups)){
    const a=g.inFlight.sort((x,y)=>x-y);
    g.median=a[Math.floor(a.length/2)]??null;
    g.min=a[0]??null;
    g.max=a.at(-1)??null;
    g.p95Ms=p95(g.ms);
    delete g.inFlight;
    delete g.ms;
  }
  return {...groups,poolWaitTicks:pool.length,forbidden};
}

export function verify(data,expected){
  const {report,run,wal,waits,samples,disk}=data;
  const {os,series,mode,commit}=expected,windows=os==='windows-2022';
  const core=report[series],start=run.start;
  valid(report.commit===commit && report.os===(windows?'win32':'linux') &&
    report.series===series && report.wal===mode && report.planner==='default' &&
    report.acceptance===false && report.diagnostic===true && report.separateGenerator===false &&
    report.durationRun===false && run.separate===false && run.mode==='a22' &&
    report.profile.warmup===300 && report.profile.duration===330 && report.profile.decisions===50 &&
    report.profile.logins===5 && report.profile.rotate===15 && integer(start) && start===wal.origin &&
    start===core.start && run.elapsedMs>=span*ms && run.elapsedMs===core.elapsedMs &&
    /^[a-f0-9]{64}$/.test(core.binarySha256) && run.binarySha256===core.binarySha256,'identity');
  const {settings:s,rows,commands,events}=wal;
  valid(s.eventCatalogVerified===true && s.fsync===true && s.fullPageWrites===true && s.synchronousCommit==='on' &&
    s.trackIoTiming===true && s.trackWalIoTiming===true && s.logCheckpoints===true && s.logEpochPrefix===true &&
    s.checkpointTimeoutSec===300 && s.checkpointCompletionTarget===.9 && s.serverVersionNum===180007 &&
    s.walSyncInWrite===['open_sync','open_datasync'].includes(s.walSyncMethod) &&
    ['open_sync','open_datasync','fdatasync','fsync','fsync_writethrough'].includes(s.walSyncMethod),'settings');
  valid(wal.mode===mode && commands.length===2 && commands.every((c,i)=>c.ok===true &&
    c.offset===[107500,347500][i] && Math.abs(c.at-start-c.offset)<1000 && c.end>=c.at && c.end<=run.stop),'control');
  const gaps={pg:coverage(rows,start,5000),waits:coverage(waits,start,5000)};
  if(windows)gaps.disk=coverage(disk,start,7000);
  const bins=Array.from({length:span},(_,second)=>({second,errors:0,decisionsFailed:0,maxMs:0,dispatchMs:0,
    ticks:0,writeTicks:0,syncTicks:0,walLockTicks:0,writerLockTicks:0,adapterWriteTicks:0,
    adapterBlockedTicks:0,ioAndBlockedTicks:0,adapterMs:0,
    volumeTime:0,volumeWrites:0,volumeBytes:0,writeQueue:null,volumeMs:null,volumeSamples:0,
    pgSamples:0,walWrites:0,walWriteMs:0,walSyncs:0,walSyncMs:0,walBytes:0,walFullPageImages:0,walBuffersFull:0,
    checkpoint:false,edge:false}));
  const bin=at=>bins[Math.floor((at-start)/ms)];
  const seen=new Set(),decisions=[],logins=[];
  let negative=0,lateStarts=0,completedLogins=0;
  for(const r of samples){
    const access=r.kind==='decision',rate=access?50:5;
    const due=r.index*ms/rate,key=r.kind+'-'+r.index;
    const positive=!access || r.index%5!==4;
    valid((access || r.kind==='login') && !seen.has(key) && integer(r.index) && r.index<span*rate &&
      finite(r.atMs) && r.atMs>=due-.01 && finite(r.latencyMs) && r.atMs+r.latencyMs<=run.elapsedMs+1 &&
      r.expected===positive && typeof r.ok==='boolean' && Number.isInteger(r.status),'samples');
    valid(r.leak===false && (positive || (!r.allowed && !r.effect)) &&
      (!r.ok || (r.status===200 && (!access || (r.allowed===positive && r.effect===positive)))),'safety');
    seen.add(key);
    const b=bins[Math.floor(due/ms)],lag=Math.max(0,r.atMs-due),elapsed=r.latencyMs+lag;
    if(!positive)negative++;
    if(r.atMs>=span*ms || r.status<0)lateStarts++;
    if(!access && r.ok)completedLogins++;
    if(!r.ok){b.errors++;if(access)b.decisionsFailed++;}
    b.maxMs=Math.max(b.maxMs,Math.ceil(elapsed));
    b.dispatchMs=Math.max(b.dispatchMs,Math.ceil(lag));
    if(due>=300000)(access?decisions:logins).push(elapsed);
  }
  valid(seen.size===span*55 && negative===span*10,'samples');
  valid(core.completed===completedLogins && core.logins===completedLogins+1 &&
    core.lateStarts===lateStarts && core.oidcErrors===run.oidcErrors,'accounting');
  const percentile=(a,p)=>Math.ceil(a.sort((x,y)=>x-y)[Math.ceil(a.length*p)-1]*1000)/1000;
  valid(core.decisionMs.p95===percentile(decisions,.95) && core.decisionMs.p99===percentile(decisions,.99) &&
    core.loginUpperMs.p95===percentile(logins,.95) && core.errors===total(bins.slice(300),'errors') &&
    core.warmupErrors===total(bins.slice(0,300),'errors'),'summary');
  valid(!core.exposed && core.falseAllows===0 && core.leaks===0 && core.revoked===true && run.revoked===true &&
    core.queue.pending===0 && core.queue.logout===0 && finite(core.queue.delivery) && core.queue.delivery<=60000,'safety');
  for(const w of waits){
    valid([w.walwait,w.walwriteio,w.walsyncio,w.wallock,w.walwritelock,w.adapterwalwrite,w.io,w.waitingadapter,w.active,w.locked,
      w.blockedbyadapter,w.adapter,w.tagged].every(integer) && w.tagged<=w.adapter && w.adapter<=w.active &&
      w.walwriteio+w.walsyncio+w.wallock<=w.walwait &&
      w.adapterwalwrite<=w.walwriteio && w.adapterwalwrite<=w.io && w.walwritelock<=w.wallock &&
      w.walwait<=w.active && w.waitingadapter<=w.adapter && w.waitingadapter<=w.locked &&
      w.blockedbyadapter<=w.locked && w.locked<=w.active && Number.isInteger(w.adapterms),'waits');
    const b=bin(w.at);
    if(!b)continue;
    b.ticks++;
    if(w.walwriteio)b.writeTicks++;
    if(w.adapterwalwrite)b.adapterWriteTicks++;
    if(w.walwritelock)b.writerLockTicks++;
    if(w.walsyncio)b.syncTicks++;
    if(w.wallock)b.walLockTicks++;
    if(w.waitingadapter)b.adapterBlockedTicks++;
    if(w.waitingadapter && (w.walwriteio || w.walsyncio))b.ioAndBlockedTicks++;
    b.adapterMs=Math.max(b.adapterMs,w.adapterms);
  }
  const metrics=['walWrites','walWriteMs','walSyncs','walSyncMs','walBytes','walFullPageImages','walBuffersFull'];
  for(const [i,r] of rows.entries()){
    const b=bin(r.at);
    if(b)b.pgSamples++;
    for(const k of [...metrics,'checkpoints','checkpointWriteMs','checkpointSyncMs','checkpointBuffers',
        'checkpointTimed','checkpointRequested']){
      valid((k.endsWith('Ms')?finite(r[k]):integer(r[k])) && (!i || r[k]>=rows[i-1][k]),'counters');
      if(i && b && metrics.includes(k))b[k]+=r[k]-rows[i-1][k];
    }
  }
  valid(total(bins,'walWrites')>0 && total(bins,'walWriteMs')>0,'counters');
  if(windows)for(const d of disk){
    valid(integer(d.writes) && integer(d.bytes) && finite(d.queue) && finite(d.writeQueue) &&
      finite(d.intervalMs) && d.intervalMs>0 && (d.writes?finite(d.writeMs):d.writeMs===null),'disk');
    const b=bin(d.at);
    if(!b)continue;
    b.volumeSamples++;
    b.volumeTime+=d.writes*(d.writeMs??0);
    b.volumeWrites+=d.writes;
    b.volumeBytes+=d.bytes;
    b.writeQueue=Math.max(b.writeQueue??0,d.writeQueue);
    b.volumeMs=ratio(b.volumeTime,b.volumeWrites);
  }
  valid(!windows || total(bins,'volumeWrites')>0,'disk');
  // Match completed pairs and keep an unfinished final checkpoint right-censored.
  const checkpoints=[];
  let open;
  for(const [i,e] of events.entries()){
    valid(integer(e.at) && (!i || e.at>=events[i-1].at),'events');
    if(e.type==='starting'){
      valid(!open && ['forced','time','immediate','wal'].every(k=>typeof e[k]==='boolean'),'events');
      open={start:e.at-start,forced:e.forced,timed:e.time,immediate:e.immediate,wal:e.wal,end:null};
      checkpoints.push(open);
    }else{
      valid(e.type==='complete' && open && [e.writeMs,e.syncMs,e.totalMs].every(integer) &&
        Math.abs(e.at-start-open.start-e.totalMs)<1000,'events');
      Object.assign(open,{end:e.at-start,writeMs:e.writeMs,syncMs:e.syncMs,totalMs:e.totalMs});
      open=null;
    }
  }
  const forced=checkpoints.filter(p=>p.forced);
  valid(mode==='forced'?forced.length===2 && commands.every((c,i)=>forced[i].immediate &&
    forced[i].end!==null && forced[i].start>=c.at-start-100 && forced[i].end<=c.end-start+100):
    !forced.length && checkpoints.some(p=>p.timed && p.end!==null),'events');
  const first=rows[0],last=rows.at(-1);
  // An overlap is time evidence only. A sampled wait can belong to a different
  // connection, and short requests can fall entirely between observations.
  const overlap={errors:0,observed:0,write:0,adapterWrite:0,sync:0,writerLock:0,checkpoint:0};
  for(const sample of samples){
    if(sample.ok)continue;
    overlap.errors++;
    const from=start+sample.atMs,to=from+sample.latencyMs;
    const during=waits.filter(row=>row.at>=from && row.at<to);
    if(during.length)overlap.observed++;
    if(during.some(r=>r.walwriteio))overlap.write++;
    if(during.some(r=>r.adapterwalwrite))overlap.adapterWrite++;
    if(during.some(r=>r.walsyncio))overlap.sync++;
    if(during.some(r=>r.walwritelock))overlap.writerLock++;
    if(checkpoints.some(p=>from-start<(p.end??Infinity) && to-start>p.start))overlap.checkpoint++;
  }
  const completed=last.checkpoints-first.checkpoints;
  valid(completed>=1 && completed<=checkpoints.length && (mode!=='forced' ||
    last.checkpointRequested-first.checkpointRequested>=2),'events');
  for(const p of checkpoints)for(const b of bins){
    const from=b.second*ms,until=from+ms;
    if(until>p.start && (p.end===null || from<p.end))b.checkpoint=true;
    if([p.start,p.end].some(t=>t!==null && until>t-2000 && from<t+2000))b.edge=true;
  }
  const window=(time,before,after)=>summarize(bins.filter(b=>b.second*ms>=time-before && b.second*ms<time+after));
  const controls=commands.map(c=>({offset:c.at-start,latencyMs:c.end-c.at,
    before:window(Math.floor((c.at-start)/ms)*ms,5000,0),during:window(Math.floor((c.at-start)/ms)*ms,0,5000)}));
  const episodes=[];
  for(const b of bins.filter(b=>b.errors)){
    const prior=episodes.at(-1);
    if(prior && prior.last+1===b.second)prior.last=b.second;
    else episodes.push({first:b.second,last:b.second});
  }
  for(const e of episodes){
    const failing=bins.slice(e.first,e.last+1);
    e.errors=total(failing,'errors');
    e.inCheckpoint=failing.some(b=>b.checkpoint);
    e.nearEdge=failing.some(b=>b.edge);
    e.writeTicks=total(failing,'writeTicks');
    e.peakAdapterMs=peak(failing,'adapterMs');
  }
  const hottest=key=>bins.slice().sort((a,b)=>b[key]-a[key] || b.maxMs-a.maxMs)[0];
  const hot=new Set([hottest('maxMs'),hottest('walWriteMs'),hottest('writeTicks'),hottest('errors')]);
  if(windows)hot.add(hottest('volumeMs'));
  const worst=[...hot].map(b=>({second:b.second,nearby:window(b.second*ms,1000,2000)}));
  const summary={...expected,binary:core.binarySha256,settings:s,gaps,checkpoints,completed,overlap,
    pressure:pressure(samples,waits,start),
    warm:summarize(bins.slice(0,300)),online:summarize(bins.slice(300)),all:summarize(bins),
    inCheckpoint:summarize(bins.filter(b=>b.checkpoint)),outside:summarize(bins.filter(b=>!b.checkpoint)),
    nearEdge:summarize(bins.filter(b=>b.edge)),errorSeconds:summarize(bins.filter(b=>b.errors)),episodes,
    observedWalIo:summarize(bins.filter(b=>b.writeTicks || b.syncTicks)),
    noObservedWalIo:summarize(bins.filter(b=>!b.writeTicks && !b.syncTicks)),
    cleanSeconds:summarize(bins.filter(b=>!b.errors)),controls,worst,deliveryMs:core.queue.delivery,
    p95:core.decisionMs.p95,p99:core.decisionMs.p99,loginP95:core.loginUpperMs.p95,
    lateStarts,completedLogins,oidcErrors:core.oidcErrors,negative,
    thresholdsMet:report.thresholdsMet};
  if(series==='combined'){
    const f=data.files;
    valid(f.revokedDenied===true && f.otherDenied===true && f.requests===330 &&
      report.activity?.phases?.online?.events===3300,'combined');
    valid(data.transfers.length===span && Math.abs(f.start-start)<1000,'transfers');
    const failed=[];
    let bytes=0;
    for(const [i,t] of data.transfers.entries()){
      valid(t.index===i && typeof t.ok==='boolean' && Number.isInteger(t.status) &&
        (t.ok?t.status===200 && t.bytes===1048576:t.bytes===0),'transfers');
      if(!t.ok)failed.push({second:i,status:t.status});
      else if(i>=300)bytes+=t.bytes;
    }
    valid(failed.length===f.errors && bytes===f.verifiedBytes,'transfers');
    summary.files={errors:f.errors,verifiedBytes:f.verifiedBytes,renewed:f.renewals,renewalErrors:f.renewalErrors,failed};
    summary.activity={visible:report.activity.phases.online.visible,timely:report.activityTimely};
  }
  const inBudget=core.decisionMs.p95<=150 && core.decisionMs.p99<=500 && core.loginUpperMs.p95<=2000 &&
    core.errors/18150<.001 && core.drainMs<=60000;
  const healthy=!core.errors && !core.warmupErrors && !core.lateStarts && !core.oidcErrors &&
    core.logins===core.completed+1;
  valid(core.thresholdsMet===inBudget && typeof report.thresholdsMet==='boolean' &&
    report.thresholdsMet===(healthy && inBudget && !report.failures && (series==='core' ||
      (report.activityTimely===true && data.files.errors===0 && data.files.renewalErrors===0))),'verdict');
  return {summary,bins};
}
