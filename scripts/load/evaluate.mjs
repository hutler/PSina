import {createReadStream} from 'node:fs';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {check,guarded,isMain,profiles,read,save,scale} from './common.mjs';

async function* lines(path){
  const input=createReadStream(path);
  const output=createInterface({input,crlfDelay:Infinity});
  try{for await(const line of output)yield JSON.parse(line)}
  finally{output.close();input.destroy()}
}
function distribution(values){
  check(values.length,'no_samples');
  values.sort((a,b)=>a-b);
  const rank=p=>Math.ceil(values[Math.ceil(values.length*p)-1]*1000)/1000;
  return {count:values.length,p50:rank(.50),p95:rank(.95),p99:rank(.99),max:rank(1)};
}
function memory(samples){
  if(!samples.length)return null;
  const mean=key=>Math.round(samples.reduce((acc,row)=>acc+row[key],0)/samples.length);
  return {count:samples.length,processBytes:mean('processBytes'),hostBytes:mean('hostBytes')};
}
const duration=x=>Number.isFinite(x) && x>=0;
export async function evaluate(nodeDir,generatorDir,output){
  const n=read(join(nodeDir,'node.json')),r=read(join(generatorDir,'run.json'));
  const {mode,runId,binarySha256}=n;
  const p=profiles[mode],smoke=mode==='smoke',hosted=mode==='hosted',soak=mode==='soak';
  check(Object.hasOwn(profiles,mode) && mode===r.mode && runId===r.runId &&
    binarySha256===r.binarySha256 && /^[a-f0-9]{64}$/.test(binarySha256),'inconsistent_lab');
  check(Object.entries(scale).every(([k,v])=>n.counts[k]===v),'inconsistent_scale');
  const times={},durations={},indices={},delays=[],phases={};
  const total=p.duration+p.warmup;
  for(const [kind,rate] of [['decision',p.decisions],['login',p.logins]]){
    times[kind]=[];
    durations[kind]=[];
    phases[kind]={connectMs:[],responseWaitMs:[]};
    indices[kind]=new Uint8Array(total*rate);
  }
  let errors=0,warmupErrors=0,falseAllows=0,leaks=0,completed=0,allLogins=0;
  let expectedAllows=0,expectedDenials=0,actualAllows=0,actualDenials=0;
  let transportErrors=0,skipped=0,lateStarts=0,timeouts=0,atCapacity=0,noSession=0;
  let peakBusy=0;
  const statuses={login:{},decision:{}};
  for await(const sample of lines(join(generatorDir,'samples.ndjson'))){
    const {index,kind,latencyMs,atMs,ok,status,allowed,effect,leak}=sample;
    const decision=kind==='decision';
    const rate=decision?p.decisions:p.logins;
    check((decision || kind==='login') && Number.isInteger(index) && indices[kind][index]===0 &&
      duration(atMs) && duration(latencyMs) && typeof ok==='boolean' && Number.isInteger(status) &&
      typeof leak==='boolean','invalid_sample');
    indices[kind][index]=1;
    const due=index*1000/rate,lag=atMs-due;
    check(lag>=-0.01 && atMs+latencyMs<=r.elapsedMs+1,'invalid_schedule');
    const warm=due<p.warmup*1000;
    const expected=!decision || index%5!==4;
    check(sample.expected===expected,'unexpected_oracle');
    const valid=ok && status===200 && (!decision || (allowed===expected && effect===expected));
    if(leak)leaks++;
    if(decision && !expected && (allowed || effect))falseAllows++;
    if(!decision && valid)allLogins++;
    if(status<0)skipped++;
    if(status===-1)atCapacity++;
    if(status===-2)noSession++;
    if(Number.isInteger(sample.busy))peakBusy=Math.max(peakBusy,sample.busy);
    if(warm){if(!valid)warmupErrors++;continue}
    if(!valid)errors++;
    if(status===0)transportErrors++;
    if(sample.timeout)timeouts++;
    statuses[kind][status]=(statuses[kind][status]??0)+1;
    for(const key of ['connectMs','responseWaitMs']){
      if(duration(sample[key]))phases[kind][key].push(sample[key]);
    }
    if(atMs>=total*1000)lateStarts++;
    if(decision){
      if(expected)expectedAllows++;else expectedDenials++;
      if(allowed===true)actualAllows++;
      if(allowed===false)actualDenials++;
    }else if(valid)completed++;
    delays.push(Math.max(0,lag));
    durations[kind].push(latencyMs);
    times[kind].push(latencyMs+Math.max(0,lag));
  }
  check(Object.values(indices).every(a=>a.every(x=>x===1)) &&
    expectedAllows===p.duration*p.decisions*0.8 && expectedDenials===p.duration*p.decisions*0.2 &&
    times.login.length===p.duration*p.logins,'missing_samples');
  const decisionMs=distribution(times.decision),loginUpperMs=distribution(times.login);
  for(const phase of Object.values(phases)){
    for(const [key,values] of Object.entries(phase))phase[key]=values.length?distribution(values):null;
  }
  const samples=[];
  for await(const m of lines(join(nodeDir,'telemetry.ndjson'))){
    check(Number.isSafeInteger(m.at) && m.processBytes>0 && m.hostBytes>0 && m.pending>=0 && m.logout>=0 &&
      m.elapsedMs>=0 && (!samples.length || m.elapsedMs>samples.at(-1).elapsedMs),'invalid_telemetry');
    samples.push(m);
  }
  check(samples.length>=2,'missing_telemetry');
  const last=samples.at(-1);
  const maxGapMs=Math.max(...samples.slice(1).map((m,i)=>m.elapsedMs-samples[i].elapsedMs));
  const hour=index=>memory(samples.filter(m=>Math.floor((m.at-r.start)/3600000)===index-1));
  const second=hour(2),eighth=hour(8);
  const memoryOK=!soak || !!(second && eighth && second.count>=60 && eighth.count>=60 &&
    eighth.processBytes<=second.processBytes*1.2);
  const errorRate=errors/(decisionMs.count+loginUpperMs.count);
  const checks={
    logins:completed===times.login.length && n.logins===1+allLogins && r.oidcErrors===0,
    reliability:errorRate<0.001 && (!smoke || warmupErrors===0),
    schedule:skipped===0 && lateStarts===0 && r.elapsedMs>=total*1000,
    exposure:falseAllows===0 && leaks===0 && n.leaked===false,
    availability:n.appRestarts===0 && n.dbRestarts===0 && maxGapMs<=60000 &&
      samples[0].at<=r.start && last.at>=r.start+total*1000-1000,
    queue:n.drained===true && last.pending===0 && last.logout===0 && duration(last.deliveryMs) &&
      last.deliveryMs<=60000 && duration(r.drainMs) && r.drainMs<=60000 && r.revoked===true,
    ...(smoke || hosted?{}:{
      host:n.dedicated && r.separate && n.ssd && n.cpu===4 && n.arch==='x64' &&
        n.totalBytes>=7.5*2**30 && n.totalBytes<=8*2**30 &&
        ((n.os==='linux' && /^Ubuntu 24\.04/.test(n.platform)) ||
         (n.os==='win32' && /Server 2022/.test(n.platform)))
    }),
    ...(smoke?{}:{
      decision:decisionMs.p95<=150 && decisionMs.p99<=500,
      login:loginUpperMs.p95<=2000,
      ...(soak?{memory:memoryOK}:{})
    })
  };
  const methodOK=Object.values(checks).every(x=>x===true);
  const evidenceOK=checks.logins && checks.schedule && checks.exposure && checks.availability &&
    n.drained===true && last.pending===0 && last.logout===0 && r.revoked===true &&
    duration(last.deliveryMs) && duration(r.drainMs);
  const report={mode,runId,binarySha256,revision:n.revision,platform:n.platform,arch:n.arch,
    acceptance:false,dedicated:n.dedicated,separate:r.separate,methodOK,evidenceOK,checks,profile:p,scale:n.counts,
    expectedAllows,expectedDenials,actualAllows,actualDenials,falseAllows,completed,serverLogins:n.logins,
    warmupErrors,errors,errorRate,transportErrors,leaks,serverLeak:n.leaked,skipped,lateStarts,oidcErrors:r.oidcErrors,
    decisionMs,loginUpperMs,dispatchLagMs:distribution(delays),externalProviderMs:null,
    phases,statuses,timeouts,peakBusy,atCapacity,noSession,
    requestOnlyMs:{login:distribution(durations.login),decision:distribution(durations.decision)},
    telemetry:{count:samples.length,maxGapMs,second,eighth},elapsedMs:r.elapsedMs,
    queueDeliveryMs:last.deliveryMs,drainMs:r.drainMs,revoked:r.revoked};
  save(output,report);
  console.log(JSON.stringify(report));
  check(hosted?evidenceOK:methodOK,'profile_failed');
  return report;
}
if(isMain(import.meta.url))await guarded(()=>evaluate(...process.argv.slice(2)));
