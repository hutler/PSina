// An isolated runner signs both OS inventories. Never execute staged programs.
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {cpSync,existsSync,mkdirSync,readFileSync,readdirSync,lstatSync,writeFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {materialize} from './materialize.mjs';

const {GITHUB_SHA:commit,GITHUB_RUN_ID:run,RUNNER_TEMP:temp}=process.env;
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const digest=path=>hash(readFileSync(path));
const version='1.0.0-rc.1';
const trusted=join(temp,'trusted');
mkdirSync(trusted);
cpSync('scripts/install',join(trusted,'install'),{recursive:true});
cpSync('scripts/bundle/verify.mjs',join(trusted,'verify.mjs'));
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const key=publicKey.export({type:'spki',format:'der'});
writeFileSync(join(trusted,'release.spki.der'),key);
const index={commit,run,version,publicationApproved:false,keySha256:hash(key),packages:{}};
for(const [os,platform,ext] of [['ubuntu-24.04','linux-x64',''],['windows-2022','windows-x64','.exe']]){
  const work=join(temp,'unsigned-'+os),delivery=join(work,'delivery');
  const tar=(...args)=>execFileSync('tar',args,{cwd:work});
  tar('-xzf','unsigned.tar.gz','--no-same-owner');
  const bytes=readFileSync(join(delivery,'manifest.json'));
  const manifest=JSON.parse(bytes);
  assert.deepEqual([manifest.version,manifest.platform,manifest.format],[version,platform,'psina-bundle-v1']);
  await materialize(delivery,platform);
  const entries=new Map(manifest.files.map(f=>[f.path,f]));
  assert.equal(entries.size,manifest.files.length);
  const check=prefix=>{
    for(const name of readdirSync(join(delivery,prefix))){
      const rel=prefix+name,file=join(delivery,rel);
      const stat=lstatSync(file);
      if(stat.isDirectory()){check(rel+'/');continue}
      assert.ok(stat.isFile() && stat.nlink===1);
      if(rel==='manifest.json')continue;
      assert.deepEqual(entries.get(rel),{path:rel,size:stat.size,sha256:digest(file)});
      entries.delete(rel);
    }
  };
  check('');
  assert.equal(entries.size,0);
  const sbom=JSON.parse(readFileSync(join(delivery,'sbom.json')));
  assert.deepEqual([sbom.commit,sbom.run,sbom.psina.profile,sbom.version],[commit,run,'release',version]);
  assert.deepEqual(sbom.products,JSON.parse(readFileSync('scripts/rc/products.json')).products);
  for(const name of ['Cargo.lock','package-lock.json','LICENSE','scripts/operations/recovery.mjs']){
    assert.equal(digest(join(delivery,name)),digest(name));
  }
  for(const f of manifest.files.filter(f=>f.path.startsWith('tools/'))){
    assert.equal(f.sha256,digest(join(trusted,f.path.slice(6))));
  }
  const binarySha256=digest(join(delivery,'bin','psina'+ext));
  assert.equal(binarySha256,digest(join(delivery,'bin','psina-server'+ext)));
  assert.ok(!existsSync(join(delivery,'manifest.sig')));
  writeFileSync(join(delivery,'manifest.sig'),sign(null,bytes,privateKey),{flag:'wx'});
  tar('-czf','candidate.tar.gz','--exclude=delivery/postgres','delivery');
  index.packages[os]={platform,binarySha256,archiveSha256:digest(join(work,'candidate.tar.gz')),
    manifestSha256:hash(bytes),sbomSha256:digest(join(delivery,'sbom.json')),files:manifest.files.length};
}
const data=Buffer.from(JSON.stringify(index,null,2)+'\n');
writeFileSync(join(trusted,'index.json'),data);
writeFileSync(join(trusted,'index.sig'),sign(null,data,privateKey));
console.log(JSON.stringify(index));
