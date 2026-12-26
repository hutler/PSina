import assert from 'node:assert/strict';
import {materialize} from './materialize.mjs';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {chmodSync,copyFileSync,existsSync,mkdirSync,readFileSync,unlinkSync} from 'node:fs';
import {join,resolve} from 'node:path';

const {RUNNER_TEMP:temp,GITHUB_SHA:commit,GITHUB_RUN_ID:run}=process.env;
const win=process.platform==='win32';
const os=win?'windows-2022':'ubuntu-24.04',exe=win?'.exe':'';
const work=join(temp,'rc'),trusted=join(work,'trusted'),delivery=join(work,'delivery');
const sha=p=>createHash('sha256').update(readFileSync(p)).digest('hex');
const trust=join(trusted,'release.spki.der');
const data=readFileSync(join(trusted,'index.json'));
const key=createPublicKey({type:'spki',format:'der',key:readFileSync(trust)});
assert.ok(verify(null,data,key,readFileSync(join(trusted,'index.sig'))));
const index=JSON.parse(data),pkg=index.packages[os];
assert.deepEqual([index.commit,index.run,index.version,index.keySha256],[commit,run,'1.0.0-rc.1',sha(trust)]);
const dest=resolve('target/debug/psina'+exe);
if(process.argv[2]==='install'){
  assert.equal(sha(join(work,'candidate.tar.gz')),pkg.archiveSha256);
  execFileSync('tar',['-xzf','candidate.tar.gz'],{cwd:work,windowsHide:true});
  await materialize(delivery,pkg.platform);
  assert.equal(sha(join(trusted,'verify.mjs')),sha('scripts/bundle/verify.mjs'));
  const result=JSON.parse(execFileSync(process.execPath,[join(trusted,'verify.mjs'),delivery,trust,index.version]));
  assert.ok(result.verified && result.manifestSha256===pkg.manifestSha256);
  assert.equal(sha(join(delivery,'sbom.json')),pkg.sbomSha256);
  mkdirSync(resolve('target/debug'),{recursive:true});
  // Detach Cargo's build hard link without writing through it.
  if(existsSync(dest))unlinkSync(dest);
  copyFileSync(join(delivery,'bin','psina'+exe),dest);
  if(!win)chmodSync(dest,0o755);
}
assert.equal(sha(dest),pkg.binarySha256);
assert.equal(sha(join(delivery,'bin','psina-server'+exe)),pkg.binarySha256);
console.log(JSON.stringify({os,run,commit,...pkg,verified:true}));
