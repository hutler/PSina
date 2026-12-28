// GitHub Actions only. Inspect exactly four named archives of the pinned run.
// Treat every artifact as data. Never load a candidate module or unpack a path
// supplied by the uploaded ZIP.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync,spawnSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const {RUNNER_TEMP:temp,GITHUB_REPOSITORY:repo,GITHUB_SHA:review}=process.env;
const proof=JSON.parse(readFileSync(new URL('./duration-proof.json',import.meta.url)));
assert.equal(repo,'hutler/PSina');
assert.ok(Number.isSafeInteger(proof.run) && /^[a-f0-9]{40}$/.test(proof.commit));
assert.equal(Object.keys(proof.archives).length,4);
const maxBuffer=64*1024**2;
const get=url=>execFileSync('gh',['api','repos/'+repo+'/actions/'+url],{maxBuffer});
const run=JSON.parse(get('runs/'+proof.run));
assert.ok(run.id===proof.run && run.head_sha===proof.commit && run.head_branch==='m22/sdk' &&
  run.path==='.github/workflows/m22-duration.yml' && run.event==='push' &&
  run.status==='completed' && ['success','failure'].includes(run.conclusion));
const list=JSON.parse(get('runs/'+proof.run+'/artifacts')).artifacts;
const dir=mkdtempSync(join(temp,'audit-'));
const script=fileURLToPath(new URL('./verify-duration.mjs',import.meta.url));
function verify(){
  const p=spawnSync(process.execPath,[script,dir,proof.commit],{encoding:'utf8',env:{},timeout:120000});
  assert.equal(p.signal,null);
  const out=JSON.parse(p.stdout);
  assert.ok(!out.acceptance && out.diagnostic);
  return {code:p.status,out};
}
function negative(path,update,stage){
  const original=readFileSync(path);
  try{
    writeFileSync(path,update(original));
    const {code,out}=verify();
    assert.ok(code===1 && !out.valid && out.reason===stage && !out.series.length,'invalid negative control: '+stage);
  }finally{writeFileSync(path,original);}
}

try{
  for(const label of ['ubuntu-24.04','windows-2022'])for(const series of ['core','combined']){
    const name='T227-'+series+'-'+label;
    const a=list.find(v=>v.name===name);
    const digest=proof.archives[name];
    assert.ok(a && !a.expired && a.workflow_run.id===proof.run && a.workflow_run.head_sha===proof.commit &&
      Number.isSafeInteger(a.id) && /^[0-9a-f]{64}$/.test(digest) && a.digest==='sha256:'+digest);
    const zip=get('artifacts/'+a.id+'/zip');
    assert.equal(zip.length,a.size_in_bytes);
    assert.equal(createHash('sha256').update(zip).digest('hex'),digest);
    const source=join(dir,name+'.zip');
    writeFileSync(source,zip,{flag:'wx'});
    const files=['report.json',...['samples.ndjson','run.json','preparation.json','report.json',
      'queues.json','waits.json'].map(f=>series+'/'+f)];
    if(series==='combined')files.push('combined/files.json','combined/transfers.json',
      'combined/plan.json','combined/planning.json','activity/report.json',
      'activity/events.csv','activity/requests.csv');
    for(const entry of files){
      const path=join(dir,name,entry);
      mkdirSync(join(path,'..'),{recursive:true});
      const data=execFileSync('unzip',['-p',source,entry],{maxBuffer,timeout:30000,env:{}});
      writeFileSync(path,data,{flag:'wx'});
    }
  }
  const linux=join(dir,'T227-core-ubuntu-24.04');
  const combined=join(dir,'T227-combined-ubuntu-24.04');
  // Mutate only temporary copies. Each failure must be specific to the
  // damaged stage, not merely a non-zero exit from an unrelated problem.
  const baseline=verify();
  console.log(JSON.stringify(baseline.out));
  assert.ok(baseline.out.valid && baseline.code===(baseline.out.thresholdsMet?0:2),'invalid evidence');
  negative(join(linux,'report.json'),b=>JSON.stringify({...JSON.parse(b),acceptance:true}),'identity');
  negative(join(linux,'core/samples.ndjson'),b=>b.subarray(b.indexOf(10)+1),'samples');
  negative(join(linux,'core/queues.json'),()=> '[]','telemetry');
  negative(join(linux,'core/waits.json'),b=>{
    const waits=JSON.parse(b);
    waits[0].blockedbyadapter=waits[0].locked+1;
    return JSON.stringify(waits);
  },'telemetry');
  negative(join(linux,'core/waits.json'),b=>{
    const waits=JSON.parse(b);
    if('streamupdates' in waits[0])delete waits[0].streamupdates;
    else waits[1].streamupdates=0;
    return JSON.stringify(waits);
  },'telemetry');
  negative(join(combined,'combined/transfers.json'),b=>JSON.stringify(JSON.parse(b).slice(1)),'transfers');
  negative(join(combined,'activity/events.csv'),b=>b.subarray(0,b.lastIndexOf(10,b.length-2)),'activity');
  const result=verify();
  assert.deepEqual(result,baseline);
  const summary={review,proof,conclusion:run.conclusion,negativeControls:7,...result.out};
  writeFileSync(join(temp,'audit.json'),JSON.stringify(summary,null,2)+'\n',{flag:'wx'});
  assert.equal(run.conclusion,result.code===0?'success':'failure','workflow disagrees with measurements');
  if(result.code===2)console.log('::warning::Verified negative duration result. F22 remains blocked.');
}finally{rmSync(dir,{recursive:true,force:true});}
