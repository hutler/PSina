// Bind the RC, regression jobs and separately downloadable evidence. This never approves release.
import assert from 'node:assert/strict';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
const {GITHUB_RUN_ID:run,GITHUB_REPOSITORY:repo,GITHUB_SHA:commit,RUNNER_TEMP:temp}=process.env;
const dir=mkdtempSync(join(temp,'check-rc-'));
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const api=path=>execFileSync('gh',['api','repos/'+repo+'/actions/'+path],{maxBuffer:48*1024*1024});
const request=path=>JSON.parse(api('runs/'+run+'/'+path+'?per_page=100'));
const receipts={};
function main(){
  const {jobs,total_count:count}=request('jobs');
  assert.equal(jobs.length,count);
  const {artifacts,total_count}=request('artifacts');
  assert.equal(artifacts.length,total_count);
  function proof(name,entry){
    const hits=artifacts.filter(a=>a.name===name && !a.expired);
    assert.equal(hits.length,1,name);
    const [a]=hits;
    const path=join(dir,String(a.id)+'.zip');
    if(!receipts[name]){
      assert.match(a.digest,/^sha256:[a-f0-9]{64}$/);
      if(entry){
        const bytes=api('artifacts/'+a.id+'/zip');
        assert.equal('sha256:'+sha(bytes),a.digest);
        writeFileSync(path,bytes,{flag:'wx'});
      }
      receipts[name]={artifact:a.id,digest:a.digest,
        url:'https://github.com/'+repo+'/actions/runs/'+run+'/artifacts/'+a.id};
    }
    if(entry)return execFileSync('unzip',['-p',path,entry],{maxBuffer:8*1024*1024});
  }
  const doc=(name,entry)=>JSON.parse(proof(name,entry));
  const key=proof('RC-trust','release.spki.der');
  const bytes=proof('RC-trust','index.json');
  assert.ok(verify(null,bytes,createPublicKey({type:'spki',format:'der',key}),proof('RC-trust','index.sig')));
  const index=JSON.parse(bytes);
  assert.deepEqual([index.run,index.commit,index.keySha256,index.publicationApproved],[run,commit,sha(key),false]);
  const dependencies=doc('Dependencies','dependencies.json');
  assert.deepEqual([dependencies.run,dependencies.commit,dependencies.rust.lock,dependencies.npm.lock],
    [run,commit,sha(readFileSync('Cargo.lock')),sha(readFileSync('package-lock.json'))]);
  const products=JSON.parse(readFileSync('scripts/rc/products.json')).products;
  const matrix={};
  for(const label of ['ubuntu-24.04','windows-2022']){
    const pkg=index.packages[label];
    proof('RC-'+label);
    const pre=doc('Preflight-'+label,'preflight.json');
    assert.deepEqual([pre.ok,pre.originalValid,pre.damagedFileRejected,pre.damagedSignatureRejected,
      pre.independentAcceptance,pre.commit,pre.binarySha256,pre.manifestSha256,pre.publicKeySha256],
      [true,true,true,true,false,commit,pkg.binarySha256,pkg.manifestSha256,index.keySha256]);
    const setup=doc('A09-'+label,'report.json');
    const reboot=doc('A09-reboot-'+label,label.startsWith('windows')?'a09-windows-report.json':'a09-linux-report.json');
    assert.deepEqual([setup.manifest,reboot.manifest,reboot.bootChanged,reboot.sameOwner,reboot.automatic],
      [pkg.manifestSha256,pkg.manifestSha256,true,true,true]);
    assert.equal(sha(proof('A09-'+label,'manifest.json')),pkg.manifestSha256);
    const linked=doc('Ecosystem-'+label,'ecosystem.json');
    assert.deepEqual([linked.T165,linked.commit,linked.os,linked.psinaSha256,linked.checks.crossClientDenials,
      linked.checks.privateDataDisclosed,linked.checks.remainingRights,linked.checks.oneSession],
      [true,commit,label,pkg.binarySha256,12,false,0,true]);
    assert.deepEqual(linked.fixtures,doc('Ecosystem-'+label,'ecosystem-fixtures.json'));
    for(const p of products){
      const v=linked.versions[p.product];
      assert.deepEqual([v.base,v.tree,v.version.split('+')[0]],[p.revision,p.tree,p.version]);
      assert.match(v.sha256,/^[a-f0-9]{64}$/);
      assert.equal(v.patch,sha(readFileSync(p.adapter+'/'+(p.product==='lode'?'core':p.product==='smelter'?'server':'store')+'.patch')));
    }
    const checks=jobs.filter(j=>j.name.includes(label) && /^(m00|m09|m1[0-5])\b/.test(j.name) && j.conclusion==='success' &&
      j.steps.some(s=>s.name==='Verify that the tested candidate is unchanged' && s.conclusion==='success'));
    assert.equal(checks.length,9,label);
    for(const n of ['1','2'])proof('A08-'+label+'-'+n);
    for(let i=10;i<=15;i++)proof('A'+i+'-'+label);
    const load={};
    for(const mode of ['smoke','hosted']){
      const r=doc('Load-'+mode+'-'+label,'report.json');
      assert.deepEqual([r.mode,r.revision,r.binarySha256,r.acceptance,r.evidenceOK,r.falseAllows,r.leaks],
        [mode,commit,pkg.binarySha256,false,true,0,0]);
      load[mode]={methodOK:r.methodOK,decisionMs:r.decisionMs,loginUpperMs:r.loginUpperMs,errorRate:r.errorRate};
    }
    matrix[label]={jobs:checks.map(j=>({id:j.id,name:j.name,url:j.html_url})),
      versions:linked.versions,negativeChecks:linked.checks.denied.length,load};
  }
  const risks={};
  const rows=readFileSync('docs/THREATS.md','utf8').split(/\r?\n/).filter(s=>/^\| R\d\d /.test(s));
  for(const row of rows){
    const id=row.slice(2,5);
    const references=row.split('|')[4].trim();
    risks[id]={references,protocols:references.match(/\bA(?:\d\d|X)\b/g),
      pending:id==='R17'?'AX':id==='R19'?'dedicated F16':null};
    assert.ok(risks[id].protocols?.length);
  }
  assert.equal(Object.keys(risks).length,19);
  const report={index,matrix,risks,receipts,dependencies,releaseReady:false,
    pending:['dedicated main and continuous 8h soak','independent AX','native runtime review','owner decision']};
  writeFileSync(join(temp,'evidence.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
}
try{main()}finally{rmSync(dir,{recursive:true})}
