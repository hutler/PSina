// Independent T227 verifier. No producer modules, credentials or network.
// Input: the download-artifact parent and the expected source revision.
// Exit 1 = invalid evidence; 2 = reproducible negative; 0 = diagnostic only.
import {createReadStream,lstatSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';

const [, ,root,revision]=process.argv;
const profile={warmup:300,duration:1800,decisions:50,logins:5,rotate:15};
const scale={people:1000,agents:100,services:20,projects:20,grants:10000};
const total=2100, durationMs=total*1000, mib=1024**2;
const boolean=v=>typeof v==='boolean';
const count=v=>Number.isSafeInteger(v) && v>=0;
const time=v=>Number.isFinite(v) && v>=0;
const array=(v,n)=>Array.isArray(v) && v.length===n;
const ids=new Set();
let stage='arguments';

function requireThat(condition){
  if(!condition)throw Error('invalid');
}
function matches(obj,expected){
  for(const [key,value] of Object.entries(expected))requireThat(same(obj[key],value));
}
function directory(parent,name){
  const path=join(parent,name);
  requireThat(lstatSync(path).isDirectory());
  return path;
}
function file(dir,name,maxMiB){
  const path=join(dir,name);
  const info=lstatSync(path);
  requireThat(info.isFile() && info.size>0 && info.size<=maxMiB*mib);
  return path;
}
function json(dir,name,limit=1){
  return JSON.parse(readFileSync(file(dir,name+'.json',limit),'utf8'));
}
function rank(sorted,p){
  return sorted[Math.ceil(sorted.length*p)-1];
}
function distribution(values){
  // Numeric sorting is built in for the typed arrays used here.
  values.sort();
  const at=p=>Math.ceil(rank(values,p)*1000)/1000;
  return {count:values.length,p50:at(.5),p95:at(.95),p99:at(.99),max:at(1)};
}

async function auditSamples(dir,run){
  stage='preparation';
  const prep=json(dir,'preparation');
  requireThat(array(prep,40));
  for(const [i,s] of prep.entries()){
    const positive=i%5!==4;
    matches(s,{index:i,status:200,ok:true,leak:false,allowed:positive,effect:positive});
    requireThat(time(s.latencyMs));
  }
  stage='samples';
  // The trace is in completion order. Retain numeric positions, not JSON objects.
  const decision=new Float64Array(90000),login=new Float64Array(9000);
  const dispatch=new Float64Array(99000);
  const starts=new Float64Array(115500).fill(-1);
  let errors=0,warmupErrors=0,falseAllows=0,leaks=0,lateStarts=0,completed=0,negative=0,used=0;
  const failures={};
  // Bucket by scheduled start, consistently with the percentiles. Delayed
  // responses can finish much later than the second to which they belong.
  const seconds=Array.from({length:total},(_,i)=>({
    second:i,decisionErrors:0,loginErrors:0,peakDelayMs:0
  }));
  const source=createReadStream(file(dir,'samples.ndjson',64),{encoding:'utf8'});
  const lines=createInterface({input:source,crlfDelay:Infinity});
  try{
    for await(const line of lines){
      requireThat(line.length>0 && line.length<2048);
      const s=JSON.parse(line);
      const {kind,index,status,ok,busy,leak,timeout,atMs,latencyMs,allowed,effect}=s;
      const access=kind==='decision';
      const rate=access?50:5;
      const expected=!access || index%5!==4;
      requireThat((access || kind==='login') && count(index) && index<total*rate &&
        count(busy) && boolean(timeout) && boolean(ok) && boolean(leak) && s.expected===expected &&
        Number.isSafeInteger(status) && (status===-1 || status===-2 || status===0 || (status>=100 && status<=599)) &&
        (!timeout || status===0) && (!ok || (status===200 && !leak)) &&
        time(atMs) && time(latencyMs) && atMs+latencyMs<=run.elapsedMs+1);
      const position=access?index+Math.ceil(index/10):11*index+1;
      const due=index*1000/rate,lag=atMs-due,warm=due<300000;
      requireThat(starts[position]===-1 && lag>=-.01);
      starts[position]=atMs;
      if(access && status>0){
        requireThat(boolean(allowed) && boolean(effect) && (!effect || allowed) &&
          (!ok || (allowed===expected && effect===expected)));
      }else requireThat(allowed===undefined && effect===undefined);
      if(s.connectMs!==undefined || s.responseWaitMs!==undefined){
        requireThat(time(s.connectMs) && time(s.responseWaitMs) && s.connectMs<=latencyMs+1 &&
          s.responseWaitMs<=latencyMs+1);
      }
      if(leak)leaks++;
      if(!expected && (allowed || effect))falseAllows++;
      if(atMs>=durationMs || status<0)lateStarts++;
      if(ok && !access)completed++;
      if(!ok){
        if(warm)warmupErrors++;else errors++;
        const cause=kind+'_'+status+(timeout?'_timeout':'');
        const bin=failures[cause]??={count:0,first:index,last:index,peakBusy:0};
        bin.count++;
        bin.first=Math.min(bin.first,index);
        bin.last=Math.max(bin.last,index);
        bin.peakBusy=Math.max(bin.peakBusy,busy);
      }
      const delay=latencyMs+Math.max(0,lag);
      const bin=seconds[Math.floor(due/1000)];
      if(!ok)bin[access?'decisionErrors':'loginErrors']++;
      bin.peakDelayMs=Math.max(bin.peakDelayMs,Math.ceil(delay));
      if(!warm){
        if(!expected)negative++;
        dispatch[used++]=Math.max(0,lag);
        (access?decision:login)[index-300*rate]=delay;
      }
    }
  }finally{lines.close();source.destroy();}
  requireThat(used===99000 && negative===18000 &&
    starts.every((at,i)=>at>=0 && (!i || starts[i-1]<=at)));
  const countErrors=s=>s.decisionErrors+s.loginErrors;
  const select=(bins,n)=>{
    requireThat(bins.reduce((sum,s)=>sum+countErrors(s),0)===n);
    return bins.sort((a,b)=>countErrors(b)-countErrors(a) || b.peakDelayMs-a.peakDelayMs)[0];
  };
  const worst={warmup:select(seconds.slice(0,profile.warmup),warmupErrors),
    measured:select(seconds.slice(profile.warmup),errors)};
  return {worst,measured:{decisionMs:distribution(decision),loginUpperMs:distribution(login),
    dispatchLagMs:distribution(dispatch),preparationMs:distribution(Float64Array.from(prep,s=>s.latencyMs)),
    errors,warmupErrors,errorRate:errors/99000,falseAllows,leaks,negative,completed,lateStarts,failures}};
}

function secondWindow(start,worst,waits,detailed){
  const from=start+worst.second*1000;
  let previousTick=from;
  const window={...worst,ticks:0,maxGapMs:0,peakLocked:0,peakBlocked:0,peakAgeMs:0};
  if(detailed)Object.assign(window,{readerWaitTicks:0,walTicks:0,concurrentTicks:0});
  for(const row of waits){
    if(row.at>=from && row.at<from+1000){
      window.ticks++;
      window.maxGapMs=Math.max(window.maxGapMs,row.at-previousTick);
      previousTick=row.at;
      window.peakLocked=Math.max(window.peakLocked,row.locked);
      window.peakBlocked=Math.max(window.peakBlocked,row.blockedbyadapter);
      window.peakAgeMs=Math.max(window.peakAgeMs,row.adapterms);
      if(detailed){
        if(row.waitingadapter)window.readerWaitTicks++;
        if(row.walwait)window.walTicks++;
        if(row.waitingadapter && row.walwait)window.concurrentTicks++;
      }
    }
  }
  window.maxGapMs=Math.max(window.maxGapMs,from+1000-previousTick);
  return window;
}

function telemetry(dir,run,combined,worst){
  stage='telemetry';
  const queues=json(dir,'queues'),waits=json(dir,'waits',8);
  const first=queues[0],last=queues.at(-1);
  requireThat(Array.isArray(queues) && Array.isArray(waits) && first.at<=run.start &&
    last.at>=run.stop && first.delivery===null);
  for(const [i,row] of queues.entries()){
    requireThat([row.at,row.logins,row.pending,row.logout].every(count) &&
      (row.delivery===null || count(row.delivery)) &&
      (!i || (row.at>=queues[i-1].at && row.logins>=queues[i-1].logins)));
  }
  const detailed=waits[0]?.streamupdates!==undefined;
  const pressure={ticks:0,blockedTicks:0,peakBlocked:0,peakAgeMs:0};
  if(detailed)Object.assign(pressure,{readerWaitTicks:0,walTicks:0,tupleTicks:0,
    xidTicks:0,advisoryTicks:0,ioTicks:0,streamUpdates:0});
  let firstUpdates;
  for(const [i,row] of waits.entries()){
    // Unquoted SQL aliases are folded to lowercase by PostgreSQL.
    requireThat([row.at,row.active,row.locked,row.files,row.adapter,row.blockedbyadapter].every(count) &&
      Number.isInteger(row.adapterms) && Number.isInteger(row.filesms) &&
      row.files+row.adapter<=row.active && row.locked<=row.active && row.blockedbyadapter<=row.locked &&
      (combined || !row.files) && (!i || row.at>=waits[i-1].at));
    requireThat((row.streamupdates!==undefined)===detailed);
    if(detailed){
      requireThat([row.tagged,row.runnable,row.io,row.lightweight,row.waitingadapter,
        row.walwait,row.xidwait,row.tuplewait,row.advisorywait,row.streamupdates,row.autoanalyzed].every(count) &&
        row.tagged===row.adapter && row.waitingadapter<=row.locked && row.walwait<=row.active &&
        row.runnable+row.io+row.lightweight+row.waitingadapter<=row.adapter &&
        row.xidwait+row.tuplewait+row.advisorywait<=row.locked);
    }
    // Sampled backend activity, never a request count or a lock duration.
    // Exclude warmup, initial snapshot and final revocation in both versions.
    if(row.at<run.start+300000 || row.at>=run.start+durationMs)continue;
    pressure.ticks++;
    if(row.blockedbyadapter)pressure.blockedTicks++;
    pressure.peakBlocked=Math.max(pressure.peakBlocked,row.blockedbyadapter);
    pressure.peakAgeMs=Math.max(pressure.peakAgeMs,row.adapterms);
    if(detailed){
      if(row.waitingadapter)pressure.readerWaitTicks++;
      if(row.walwait)pressure.walTicks++;
      if(row.io)pressure.ioTicks++;
      if(row.tuplewait)pressure.tupleTicks++;
      if(row.xidwait)pressure.xidTicks++;
      if(row.advisorywait)pressure.advisoryTicks++;
      firstUpdates??=row.streamupdates;
      pressure.streamUpdates=row.streamupdates-firstUpdates;
      requireThat(pressure.streamUpdates>=0);
    }
  }
  // The sampler can skip a busy tick. Require both monitors throughout
  // the measured run, including warmup, without inventing exact tick counts.
  for(const rows of [queues,waits]){
    const minutes=new Set();
    for(const row of rows){
      const offset=row.at-run.start;
      if(offset>=0 && offset<durationMs)minutes.add(Math.floor(offset/60000));
    }
    requireThat(minutes.size===35);
  }
  if(combined){
    stage='planning';
    const plans=json(dir,'plan'),timings=json(dir,'planning');
    requireThat(array(plans,7) && array(timings,6));
    let calls=0;
    for(const p of plans){
      requireThat(count(p.ms) && count(p.grantChecks) && p.assignments===12 &&
        p.calls===(calls+=p.grantChecks));
    }
    for(const [i,name] of ['default','noJit','join4','join1','generic','defaultAgain'].entries()){
      const {settings,elapsed}=timings[i];
      requireThat(timings[i].name===name && boolean(settings.available) &&
        array(elapsed,3) && elapsed.every(count));
      matches(settings,{mode:i===4?'force_generic_plan':'auto',joins:['8','8','4','1','8','8'][i]});
    }
  }
  pressure.worstSecond=secondWindow(run.start,worst.measured,waits,detailed);
  pressure.worstWarmupSecond=secondWindow(run.start,worst.warmup,waits,detailed);
  return {queue:last,logins:last.logins-first.logins,pressure};
}

function files(dir,report){
  stage='transfers';
  const f=json(dir,'files'),raw=json(dir,'transfers');
  requireThat(array(raw,total) && count(f.start) && boolean(f.revokedDenied) &&
    count(f.renewals) && count(f.renewalErrors) && f.renewals+f.renewalErrors===11 &&
    count(f.confirmedChecks) && count(f.interrupted) && time(f.maxCheckMs) &&
    (f.freshMfa===true || (!f.revokedDenied && f.freshMfa===undefined)));
  matches(f.profile,{preparedVersions:1,versionBytes:mib,transfersPerSecond:1,
    policy:{version:1,maxBytes:25*mib,ownerBytes:250*mib,projectBytes:2048*mib,
      retentionMs:2592000000,uploadMs:3600000}});
  const times=[];
  let errors=0,verifiedBytes=0,lateStarts=0,previous=-1;
  for(const [index,s] of raw.entries()){
    const at=index*1000+s.lagMs;
    requireThat(s.index===index && boolean(s.ok) && count(s.bytes) && s.bytes<=mib &&
      count(s.status) && s.status<=599 && (!s.ok || (s.status===200 && s.bytes===mib)) &&
      Number.isFinite(s.lagMs) && s.lagMs>=-.01 && time(s.elapsedMs) && at>=previous);
    previous=at;
    if(!s.ok)errors++;
    if(s.lagMs>=1000)lateStarts++;
    if(index>=300){
      if(s.ok)verifiedBytes+=mib;
      times.push(s.elapsedMs+Math.max(0,s.lagMs));
    }
  }
  times.sort((a,b)=>a-b);
  matches(f,{errors,verifiedBytes,lateStarts,otherDenied:true,requests:1800,p95Ms:rank(times,.95)});
  const passed=f.revokedDenied && f.freshMfa && !errors && !lateStarts && !f.interrupted &&
    !f.renewalErrors && f.confirmedChecks>=4200 && verifiedBytes===1800*mib;
  // The runner persists files.json even when the final file assertion
  // rejects the transfer promise and report.files is consequently absent.
  requireThat(passed?same(report.files,f):report.files===undefined);
  return {start:f.start,passed,errors,verifiedBytes,renewalErrors:f.renewalErrors,
    revokedDenied:f.revokedDenied};
}

function csv(dir,name,header){
  const rows=readFileSync(file(dir,name+'.csv',4),'utf8').split(/\r?\n/);
  if(rows.at(-1)==='')rows.pop();
  requireThat(rows.shift()===header && rows.length===21020);
  return rows;
}
function decimal(s){
  requireThat(/^-?\d+(?:\.\d{1,3})?$/.test(s) && Number.isFinite(Number(s)));
  return Number(s);
}
function activity(rootDir,report){
  stage='activity';
  const dir=directory(rootDir,'activity');
  const a=json(dir,'report');
  const durations={warm:300,online:1800,offline:2};
  requireThat(same(report.activity,a));
  matches(a,{profile:'A22-diagnostic',commit:revision,os:report.os,node:report.node,
    seeded:10000,projects:2,sources:5,users:100,requestsPerSec:10,eventsPerSec:10,
    transport:'loopback-http',policies:'in-process',durations});
  const requests=csv(dir,'requests','phase,sample,disconnected_product,success,http_ms');
  const events=csv(dir,'events','phase,sample,committed_ms,dispatch_lag_ms,offline_queue,commit_to_visible_ms');
  let n=0,previous=-1,phaseStart=0,timely=true;
  const p95=values=>rank(values.sort((x,y)=>x-y),.95);
  for(const [name,seconds] of Object.entries(durations)){
    const phase=a.phases[name],pages=[],lags=[],visible=[];
    let queued=0,latestStart=Infinity;
    requireThat(count(phase.wallStart) && time(phase.elapsedMs) && phase.elapsedMs>=seconds*1000-100 &&
      Math.abs(phase.wallStart-a.phases.warm.wallStart-phaseStart)<1000);
    for(let i=0;i<seconds*10;i++,n++){
      const req=requests[n].split(','),ev=events[n].split(',');
      // The fifth source (Shnir) alone is disconnected in the last phase.
      const behind=name==='offline' && (Math.floor(n/2)+Math.floor(n/100))%5===4;
      requireThat(req.length===5 && ev.length===6 && req[0]===name && ev[0]===name &&
        req[1]===String(i) && ev[1]===String(i) && req[2]===(behind?'1':'0') &&
        ev[4]===req[2] && req[3]==='1');
      const committed=decimal(ev[2]),lag=decimal(ev[3]),page=decimal(req[4]),event=decimal(ev[5]);
      // Timers can wake early. Dispatch lag is signed; all other durations
      // are positive. Event and request timestamps are rounded to 0.001 ms.
      requireThat(committed>=previous && committed>=phaseStart+i*100+lag-1 &&
        time(page) && time(event) && (behind || event+.001>=page));
      latestStart=Math.min(latestStart,committed-i*100-lag);
      previous=committed;
      pages.push(page);
      lags.push(lag);
      if(behind)queued++;else visible.push(event);
    }
    matches(phase,{requests:pages.length,events:seconds*10,queued,visible:visible.length,
      p95PageMs:p95(pages),p95EventMs:p95(visible),p95LagMs:p95(lags)});
    // The producer compares unrounded values, then serializes three decimals.
    // Exactly on a rounded boundary the original boolean disambiguates it.
    const margins=[2000-phase.p95PageMs,10000-phase.p95EventMs,100-phase.p95LagMs];
    // elapsed is sampled just after dispatch. The older evidence records
    // only elapsedMs after awaiting all outstanding responses. Bound the
    // first interval by the last commit and the full interval (offline
    // responses can still be waiting a second after the last dispatch).
    const lower=previous-latestStart,limit=seconds*1000+1000;
    const upper=phase.elapsedMs;
    requireThat(lower<=upper+.002 && boolean(phase.timely) &&
      (phase.timely?margins.every(m=>m>=0) && lower<=limit+.002:
        margins.some(m=>m<=0) || upper>=limit));
    timely&&=phase.timely;
    phaseStart+=phase.elapsedMs;
  }
  const {counters,recovery}=a;
  const checks=['duplicates','wrongCards','wrongCounts','wrongScope','missing','errors'];
  requireThat(checks.every(k=>count(counters[k])) && counters.timeouts===20 &&
    time(recovery.syncMs) && time(recovery.verifiedMs) && recovery.syncMs<=recovery.verifiedMs);
  matches(recovery,{checked:31020,users:100,confirmed:4});
  const passed=checks.every(k=>counters[k]===0) && recovery.verifiedMs<=60000;
  requireThat(a.passed===passed && (passed?a.failure===undefined:typeof a.failure==='string'));
  return {passed,timely,start:a.phases.warm.wallStart,online:a.phases.online.wallStart,
    pageP95:a.phases.online.p95PageMs,eventP95:a.phases.online.p95EventMs};
}

async function verify(label,os,series,binary){
  stage='identity';
  const base=directory(root,'T227-'+series+'-'+label);
  const dir=directory(base,series);
  const report=json(base,'report'),core=json(dir,'report'),run=json(dir,'run');
  const combined=series==='combined';
  matches(report,{commit:revision,arch:'x64',os,series,profile,planner:'default',
    diagnostic:true,acceptance:false,durationRun:true,separateGenerator:false,[series]:core});
  requireThat(report[combined?'core':'combined']===undefined && count(report.cpu) && report.cpu>0 &&
    count(report.memoryBytes) && report.memoryBytes>0 && /^v24\.\d+\.\d+$/.test(report.node) &&
    typeof report.platform==='string' && report.platform.length>0);
  requireThat(typeof core.binarySha256==='string' && /^[a-f0-9]{64}$/.test(core.binarySha256) &&
    (binary===undefined || binary===core.binarySha256));
  matches(run,{mode:'a22',binarySha256:core.binarySha256,separate:false,externalProviderMs:null});
  requireThat(typeof run.runId==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(run.runId) &&
    !ids.has(run.runId) && count(run.start) && count(run.stop) && count(run.oidcErrors) &&
    run.oidcErrors<=700 && boolean(run.revoked) && time(run.elapsedMs) && time(run.drainMs) &&
    run.elapsedMs>=durationMs && durationMs+run.drainMs>=run.elapsedMs &&
    Math.abs(run.stop-run.start-durationMs-run.drainMs)<1000);
  ids.add(run.runId);
  const {measured,worst}=await auditSamples(dir,run);
  const {queue,logins,pressure}=telemetry(dir,run,combined,worst);
  stage='summary';
  const {decisionMs,loginUpperMs,errors,warmupErrors,leaks,falseAllows,lateStarts,completed}=measured;
  const within=decisionMs.p95<=150 && decisionMs.p99<=500 && loginUpperMs.p95<=2000 &&
    measured.errorRate<.001 && run.drainMs<=60000 && queue.delivery!==null && queue.delivery<=60000;
  matches(core,{...measured,scale,logins,queue,start:run.start,elapsedMs:run.elapsedMs,
    revoked:run.revoked,oidcErrors:run.oidcErrors,drainMs:run.drainMs,thresholdsMet:within});
  requireThat(boolean(core.exposed));
  const healthy=!errors && !warmupErrors && !leaks && !falseAllows && !lateStarts &&
    !run.oidcErrors && run.revoked && !core.exposed && !queue.pending && !queue.logout &&
    queue.delivery!==null && logins===completed+1;
  let failure=healthy?null:'invalid_core_result',timely=true;
  const result={os,series,binarySha256:core.binarySha256,decisionP95:decisionMs.p95,decisionP99:decisionMs.p99,
    loginP95:loginUpperMs.p95,errors,warmupErrors,falseAllows,leaks,lateStarts,deliveryMs:queue.delivery,
    revoked:run.revoked,oidcErrors:run.oidcErrors,exposed:core.exposed};
  if(combined){
    const transfers=files(dir,report);
    const feed=activity(base,report);
    stage='overlap';
    const overlap={filesStartSkewMs:transfers.start-run.start,activityStartSkewMs:feed.start-run.start,
      onlineStartSkewMs:feed.online-run.start-300000};
    const aligned=Object.values(overlap).every(v=>Math.abs(v)<1000);
    timely=feed.timely;
    if(!feed.passed || !transfers.passed){
      requireThat(report.overlap===undefined && report.activityTimely===undefined);
      if(!feed.passed)failure='activity_result';
      else if(transfers.revokedDenied)failure='file_transfer';
      else{
        const reason=report.failures?.combined?.reason;
        requireThat(['files_fresh_mfa','files_oidc','files_authorize','files_login','files_session',
          'files_identity','files_mutation','file_exposure','load_failed'].includes(reason));
        failure=reason;
      }
    }else{
      requireThat(same(report.overlap,overlap) && report.activityTimely===(aligned?timely:undefined));
      if(!aligned)failure='unmatched_windows';
    }
    Object.assign(result,{fileErrors:transfers.errors,verifiedBytes:transfers.verifiedBytes,
      renewalErrors:transfers.renewalErrors,revokedDenied:transfers.revokedDenied,
      pageP95:feed.pageP95,eventP95:feed.eventP95,activityTimely:timely,aligned});
  }else{
    requireThat(['activity','files','overlap','activityTimely'].every(k=>report[k]===undefined));
  }
  stage='verdict';
  const passed=failure===null && within && timely;
  requireThat(report.thresholdsMet===passed && (failure===null?report.failures===undefined:
    same(Object.keys(report.failures),[series]) && report.failures[series].reason===failure));
  return {...result,pressure,passed};
}

const output={diagnostic:true,acceptance:false,valid:false,thresholdsMet:false,series:[]};
try{
  requireThat(process.argv.length===4 && !!root && /^[a-f0-9]{40}$/.test(revision));
  for(const [label,os] of [['ubuntu-24.04','linux'],['windows-2022','win32']]){
    const core=await verify(label,os,'core');
    const combined=await verify(label,os,'combined',core.binarySha256);
    output.series.push(core,combined);
  }
  output.valid=true;
  output.thresholdsMet=output.series.every(s=>s.passed);
  if(!output.thresholdsMet)process.exitCode=2;
}catch{
  // Never emit paths, stack traces, raw values, or text supplied by an artifact.
  output.reason=stage;
  output.series=[];
  process.exitCode=1;
}
console.log(JSON.stringify(output));
