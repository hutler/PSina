// Record only component coordinates and advisory identifiers, never environment or command output.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import assert from 'node:assert/strict';

function audit(cmd,...args) {
  const r=spawnSync(cmd,args,{encoding:'utf8',timeout:240000,maxBuffer:32*1024*1024});
  assert.ok([0,1].includes(r.status),cmd+' did not complete');
  const data=JSON.parse(r.stdout);
  assert.ok(!data.error,cmd+' did not produce an audit');
  return data;
}
const sha=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
const npm=audit('npm','audit','--omit=dev','--json');
const rust=audit('cargo','audit','--json');
assert.equal(npm.auditReportVersion,2);
assert.ok(npm.metadata.dependencies.total>0 && rust.lockfile['dependency-count']>0);
const vulnerabilities=rust.vulnerabilities;
assert.equal(vulnerabilities.count,vulnerabilities.list.length);
const simplify=x=>({id:x.advisory?.id,component:x.package.name,version:x.package.version});
const report={commit:process.env.GITHUB_SHA,run:process.env.GITHUB_RUN_ID,checkedAt:new Date().toISOString(),
  rust:{lock:sha('Cargo.lock'),database:rust.database,packages:rust.lockfile['dependency-count'],
    findings:vulnerabilities.list.map(simplify),warnings:Object.fromEntries(
      Object.entries(rust.warnings??{}).map(([k,list])=>[k,list.map(simplify)]))},
  npm:{lock:sha('package-lock.json'),packages:npm.metadata.dependencies,counts:npm.metadata.vulnerabilities,
    findings:Object.values(npm.vulnerabilities).map(({name,severity,via})=>({name,severity,
      via:via.map(v=>typeof v==='string'?v:v.source)}))},
  scope:'Cargo.lock and npm production graph. Excludes native runtime, system and standalone product binaries.'};
writeFileSync(join(process.env.RUNNER_TEMP,'dependencies.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(report));
assert.equal(vulnerabilities.count,0,'Review Rust advisories');
assert.equal(npm.metadata.vulnerabilities.high+npm.metadata.vulnerabilities.critical,0,'Review npm advisories');
