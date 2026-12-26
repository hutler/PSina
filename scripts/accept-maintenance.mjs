// Use successful product runs on main or the four frozen workflows in the current run.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';

const {GITHUB_SHA:commit,GITHUB_REPOSITORY:repo,RUNNER_TEMP:temp}=process.env;
const api=path=>execFileSync('gh',['api','repos/'+repo+'/actions/'+path],{maxBuffer:5242880});
const frozen=process.argv[2]==='--candidate';
const runs=frozen?[]:JSON.parse(api('runs?event=push&branch=main&head_sha='+commit+'&per_page=100')).workflow_runs;
const products={10:'lode',11:'potaskuha',13:'shnir',14:'smelter'};
const evidence=[];
const dir=mkdtempSync(join(temp,'maintenance-'));
try{
  for(const [phase,product] of Object.entries(products)){
    const run=frozen?{id:process.env.GITHUB_RUN_ID}:runs.find(r=>r.path==='.github/workflows/m'+phase+'.yml' && r.head_sha===commit &&
      r.event==='push' && r.head_branch==='main' && r.conclusion==='success');
    assert.ok(run,'Missing successful main run for '+product);
    const artifacts=JSON.parse(api('runs/'+run.id+'/artifacts?per_page=100')).artifacts;
    for(const [label,os] of [['ubuntu-24.04','linux'],['windows-2022','win32']]){
      const matches=artifacts.filter(a=>a.name==='A'+phase+'-'+label && !a.expired);
      assert.equal(matches.length,1);
      const [a]=matches;
      const zip=api('artifacts/'+a.id+'/zip');
      assert.equal('sha256:'+createHash('sha256').update(zip).digest('hex'),a.digest);
      const path=join(dir,a.id+'.zip');
      writeFileSync(path,zip,{flag:'wx'});
      const report=JSON.parse(execFileSync('unzip',['-p',path,'maintenance-'+product+'.json'],{maxBuffer:65536}));
      assert.equal(report.commit,commit);
      assert.equal(report.T155,product);
      assert.equal(report.os,os);
      for(const field of ['tlsRotated','signingRotated','oldPeerDenied','oldSessionDenied','deadlinesEqual','newApproval']){
        assert.equal(report[field],true,field);
      }
      const {recovery:r,lagMs,afterAckMs,remaining,assignments}=report;
      assert.ok(r.sameData && r.oldGrantsRevoked && r.adapters>0 && r.confirmedAt>=r.backupAt);
      assert.ok(r.rpoMs>=0 && r.rpoMs<=86400000 && r.rtoMs>0 && r.rtoMs<=3600000);
      assert.ok(lagMs>=10000 && afterAckMs===0 && remaining===assignments-1);
      evidence.push({product,os,run:run.id,artifact:a.id,digest:a.digest,lagMs,afterAckMs,
        assignments,remaining,rpoMs:r.rpoMs,rtoMs:r.rtoMs});
    }
  }
  assert.equal(evidence.length,8);
  console.table(evidence.map(({product,os,lagMs,afterAckMs,rpoMs,rtoMs})=>
    ({product,os,lagMs,afterAckMs,rpoMs,rtoMs})));
  writeFileSync(join(temp,'maintenance.json'),JSON.stringify({commit,evidence}),{flag:'wx'});
}finally{
  rmSync(dir,{recursive:true});
}
