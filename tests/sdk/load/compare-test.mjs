// Reproduce a setup refusal without touching the actual measurements or ACLs.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {diagnostic} from '../../../scripts/load/generate.mjs';

const temp=mkdtempSync(join(process.env.RUNNER_TEMP,'compare-'));
try{
  const summary=join(temp,'summary.md');
  let start=0;
  const series=()=>({
    start:start+=30000,binarySha256:'0'.repeat(64),errors:0,warmupErrors:0,
    decisionMs:{count:diagnostic.duration*diagnostic.decisions,p95:10,p99:20},
    loginUpperMs:{count:diagnostic.duration*diagnostic.logins,p95:30}
  });
  for(const folder of ['first','','compare']){
    const root=join(temp,folder,'a22-load');
    mkdirSync(root,{recursive:true});
    const report={diagnostic:true,acceptance:false,separateGenerator:false,commit:process.env.GITHUB_SHA,
      os:process.platform,planner:folder?'check1':'default',profile:diagnostic,core:series(),
      thresholdsMet:folder!=='first'};
    if(report.thresholdsMet)report.combined=series();
    else report.failures={combined:{reason:'test_acl'}};
    writeFileSync(join(root,'report.json'),JSON.stringify(report));
  }
  const test=spawnSync(process.execPath,[fileURLToPath(new URL('./compare.mjs',import.meta.url))],{
    env:{...process.env,RUNNER_TEMP:temp,GITHUB_STEP_SUMMARY:summary},encoding:'utf8',timeout:30000
  });
  assert.equal(test.status,1);
  assert.match(test.stderr,/A22 diagnostic violation/);
  const text=readFileSync(summary,'utf8');
  assert.ok(text.includes('|1|check1|combined|incomplete (test_acl)|') &&
    text.includes('|3|check1|combined|10 / 20|') && text.includes('Failed series: 1\n'));
}finally{rmSync(temp,{recursive:true,force:true});}
