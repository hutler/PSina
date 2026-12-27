// Read the pinned ZIPs by fixed entry names only. Never unpack arbitrary paths.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {verify} from './wal-verify.mjs';
import {correlate,selfTest} from './pressure.mjs';

const {RUNNER_TEMP:temp,GITHUB_REPOSITORY:repo,GITHUB_SHA:review}=process.env;
const proof=JSON.parse(readFileSync(new URL('./wal-proof.json',import.meta.url)));
assert.equal(repo,'hutler/PSina');
assert.ok(Number.isSafeInteger(proof.run) && /^[a-f0-9]{40}$/.test(proof.commit));
const maxBuffer=32*1024**2;
const get=url=>execFileSync('gh',['api','repos/'+repo+'/actions/'+url],{maxBuffer,timeout:60000});
const run=JSON.parse(get('runs/'+proof.run));
assert.ok(run.id===proof.run && run.head_sha===proof.commit && run.head_branch==='m22/sdk' &&
  run.path==='.github/workflows/m22-wal.yml' && run.event==='push' &&
  run.status==='completed' && ['success','failure'].includes(run.conclusion));
const list=JSON.parse(get('runs/'+proof.run+'/artifacts')).artifacts;
const dir=mkdtempSync(join(temp,'wal-audit-'));
const out=join(temp,'wal-review');
const matrix=[
  ['windows-2022','core','natural',1],['windows-2022','core','natural',2],
  ['windows-2022','core','forced',1],['windows-2022','combined','natural',1],
  ['ubuntu-24.04','core','natural',1]
];
const result={acceptance:false,diagnostic:true,review,proof,conclusion:run.conclusion,series:[],negativeControls:0};
const ids=new Set(),binary=new Map();
const lines=b=>b.trim().split('\n').map(s=>JSON.parse(s));
// A second, independent matching algorithm. Sweep in event order, consuming
// the earliest expiring eligible request. The original 5 ms window is fixed.
// 0/20 ms only describe sensitivity to the two clocks on the same host.
function matches(samples,events,start,status,kinds,tolerance){
  const pending=samples.filter(s=>s.kind==='decision' && s.status===status)
    .map(s=>[s.atMs-tolerance,s.atMs+s.latencyMs+tolerance]).sort((a,b)=>a[1]-b[1]);
  let matched=0;
  for(const event of events){
    if(!kinds.includes(event.event))continue;
    const time=event.at-start;
    const index=pending.findIndex(([a,b])=>a<=time && time<=b);
    if(index>=0){pending.splice(index,1);matched++;}
  }
  return matched;
}
function reconcile(record,{samples,run,wal}){
  const {events,counts,byStatus}=record;
  const logs=events.map(e=>'T227 '+e.at+' '+e.event+' '+e.occupied).join('\n');
  assert.deepEqual(correlate(logs,samples,run.start),record);
  assert.equal(wal.settings.deadlocksVerified,true);
  for(const [i,row] of wal.rows.entries()){
    assert.ok(Number.isSafeInteger(row.deadlocks) && row.deadlocks>=0 &&
      (!i || row.deadlocks>=wal.rows[i-1].deadlocks),'deadlock_counter');
  }
  const deadlocks=wal.rows.at(-1).deadlocks-wal.rows[0].deadlocks;
  const fullByTolerance={};
  for(const t of [0,5,20])fullByTolerance[t]=matches(samples,events,run.start,0,['full'],t);
  assert.equal(matches(samples,events,run.start,0,['full','tls'],5),byStatus[0].matched);
  assert.equal(matches(samples,events,run.start,403,['request','dispatch','timeout'],5),byStatus[403].matched);
  const rejected=samples.filter(s=>s.kind==='decision' && s.status===403);
  const paired=matches(samples,events,run.start,403,['deadlock'],5);
  const deadlockTimes=events.filter(e=>e.event==='deadlock').map(e=>e.at-run.start);
  const logins=samples.filter(s=>s.kind==='login' && s.status===403).length;
  return {counts,deadlocks,deadlockTimes,decision403:rejected.length,login403:logins,
    matchingDeadlocks:paired,noResponse:byStatus[0].samples,fullByTolerance,
    unmatchedEvents:byStatus[0].unmatchedEvents,unmatchedRequests:byStatus[0].unmatchedSamples};
}
try{
  assert.equal(selfTest(),true);
  mkdirSync(out);
  assert.equal(Object.keys(proof.archives).length,matrix.length);
  for(const [os,series,mode,repeat] of matrix){
    const name=['T227-wal',series,mode,repeat,os].join('-');
    const expected={os,series,mode,repeat,commit:proof.commit};
    const a=list.find(v=>v.name===name);
    const digest=proof.archives[name];
    assert.ok(a && !a.expired && a.workflow_run.id===proof.run && a.workflow_run.head_sha===proof.commit &&
      Number.isSafeInteger(a.id) && /^[0-9a-f]{64}$/.test(digest) && a.digest==='sha256:'+digest);
    const zip=get('artifacts/'+a.id+'/zip');
    assert.equal(zip.length,a.size_in_bytes);
    assert.equal(createHash('sha256').update(zip).digest('hex'),digest);
    const source=join(dir,name+'.zip');
    writeFileSync(source,zip,{flag:'wx'});
    const read=entry=>execFileSync('unzip',['-p',source,entry],{maxBuffer,timeout:30000,env:{},encoding:'utf8'});
    const load=file=>JSON.parse(read(series+'/'+file+'.json'));
    const data={report:JSON.parse(read('report.json')),run:load('run'),wal:load('wal'),waits:load('waits'),
      samples:lines(read(series+'/samples.ndjson'))};
    if(os==='windows-2022')data.disk=lines(read(series+'/disk.ndjson'));
    if(series==='combined'){
      data.files=load('files');
      data.transfers=load('transfers');
    }
    assert.ok(data.run.runId && !ids.has(data.run.runId));
    ids.add(data.run.runId);
    const {summary,bins}=verify(data,expected);
    const pressure=load('pressure');
    summary.server=reconcile(pressure,data);
    if(!binary.has(os))binary.set(os,summary.binary);
    assert.equal(binary.get(os),summary.binary);
    if(!result.series.length){
      function reject(stage,bad){
        assert.throws(()=>verify({...data,...bad},expected),e=>e.message===stage);
        result.negativeControls++;
      }
      const {wal,waits,disk,samples}=data;
      reject('samples',{samples:samples.slice(1)});
      reject('settings',{wal:{...wal,settings:{...wal.settings,fsync:false}}});
      reject('settings',{wal:{...wal,settings:{...wal.settings,eventCatalogVerified:false}}});
      reject('events',{wal:{...wal,events:[]}});
      reject('control',{wal:{...wal,commands:[]}});
      reject('coverage',{waits:waits.filter(w=>Math.abs(w.at-wal.origin-175000)>6000)});
      reject('waits',{waits:[{...waits[0],walwriteio:waits[0].active+1},...waits.slice(1)]});
      reject('waits',{waits:[{...waits[0],tagged:waits[0].adapter+1},...waits.slice(1)]});
      reject('disk',{disk:[{...disk[0],writeMs:-1},...disk.slice(1)]});
      reject('counters',{wal:{...wal,rows:[{...wal.rows[0],walBytes:wal.rows[1].walBytes+1},...wal.rows.slice(1)]}});
      const {server,...raw}=summary;
      assert.deepEqual(verify(data,expected).summary,raw);
      assert.deepEqual(reconcile(pressure,data),server);
      assert.throws(()=>reconcile({...pressure,events:pressure.events.filter(e=>e.event!=='ready')},data),
        /pressure_ready/);
      assert.throws(()=>reconcile(pressure,{...data,wal:{...wal,rows:[{...wal.rows[0],deadlocks:-1}]}}),
        /deadlock_counter/);
      result.negativeControls+=2;
    }
    writeFileSync(join(out,name+'.ndjson'),bins.map(b=>JSON.stringify(b)).join('\n')+'\n',{flag:'wx'});
    result.series.push(summary);
    console.log(JSON.stringify({name,errors:summary.all.errors,checkpointCount:summary.completed,gaps:summary.gaps,
      poolWaitTicks:summary.pressure.poolWaitTicks,server:summary.server}));
  }
  assert.ok(result.series.some(s=>s.os==='windows-2022' && s.all.writeTicks>0),
    'No direct Windows IO:WalWrite observations, attribution inconclusive');
  result.thresholdsMet=result.series.every(s=>s.thresholdsMet);
  assert.equal(run.conclusion,result.thresholdsMet?'success':'failure');
  writeFileSync(join(out,'audit.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
}finally{rmSync(dir,{recursive:true,force:true});}
