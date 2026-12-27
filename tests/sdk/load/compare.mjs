// Compare a function-local plan before and after the stock configuration. A passing
// repeat cannot override a failed job step or count as acceptance evidence.
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {appendFileSync} from 'node:fs';
import {read} from '../../../scripts/load/common.mjs';
import {diagnostic} from '../../../scripts/load/generate.mjs';

const {RUNNER_TEMP,GITHUB_STEP_SUMMARY,GITHUB_SHA}=process.env;
const lines=['### T227 · diagnostic only','',
  '|Order|Planner|Load|Decision p95 / p99 ms|Login p95 ms|Errors|Warmup errors|',
  '|---|---|---|---|---|---|---|'];
let binary,lastEnd=0;
const failed=[];
for(const [folder,planner,position] of [
  ['first','check1',1],['','default',2],['compare','check1',3]
]){
  const report=read(join(RUNNER_TEMP,folder,'a22-load','report.json'));
  assert.ok(report.diagnostic && report.acceptance===false && report.separateGenerator===false);
  assert.equal(report.commit,GITHUB_SHA);
  assert.equal(report.os,process.platform);
  assert.equal(report.planner,planner);
  assert.deepEqual(report.profile,diagnostic);
  for(const name of ['core','combined']){
    const r=report[name];
    assert.match(r.binarySha256,/^[a-f0-9]{64}$/);
    binary??=r.binarySha256;
    assert.equal(r.binarySha256,binary);
    assert.ok(r.start>=lastEnd);
    lastEnd=r.start+(diagnostic.duration+diagnostic.warmup)*1000;
    assert.equal(r.decisionMs.count,diagnostic.duration*diagnostic.decisions);
    assert.equal(r.loginUpperMs.count,diagnostic.duration*diagnostic.logins);
    lines.push(`|${position}|${planner}|${name}|${r.decisionMs.p95} / ${r.decisionMs.p99}|${r.loginUpperMs.p95}|${r.errors}|${r.warmupErrors}|`);
  }
  if(report.failures || !report.thresholdsMet)failed.push(position);
}
lines.push('',`SHA-256 \`${binary}\``,'',`Failed series: ${failed.join(', ')||'none'}`,'');
appendFileSync(GITHUB_STEP_SUMMARY,lines.join('\n'));
assert.deepEqual(failed,[],'A22 diagnostic violation');
