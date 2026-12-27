// Build in an empty staging directory. Never copy a developer's installed
// modules, environment, profiles or local credentials into the service.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync,
  readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const source=fileURLToPath(new URL('../',import.meta.url));
const payload=[
  'LICENSE','files/start.mjs','files/probe.mjs','files/authority.mjs','files/server.mjs',
  'files/download.mjs','files/store.mjs','files/store.sql','files/shares.mjs','files/shares.sql',
  'files/maintenance.mjs','files/scan.mjs','files/checker/inspect.mjs',
  'files/checker/package.json','files/checker/package-lock.json',
  'files/public/files.css','files/public/files.js','files/public/index.html',
  'examples/adapter/transport.mjs','examples/adapter/store.mjs','examples/oidc/client.mjs',
  'scripts/operations/operator.mjs','schemas/extensions/files.json','schemas/extensions/manifest.schema.json',
  'docs/FILES.md','docs/FILES-IDENTITY.md','docs/FILES-INSTALL.md','docs/FILES-STORAGE.md','docs/EXTENSIONS-MANIFEST.md',
  'docs/EXTENSIONS-TRUST.md','docs/EXTENSIONS-REGISTRY.md'
];
const sha=data=>createHash('sha256').update(data).digest('hex');
function need(ok){if(!ok)throw Error('invalid_package');}
function copy(from,to){
  need(lstatSync(from).isFile());
  mkdirSync(dirname(to),{recursive:true});
  copyFileSync(from,to);
}
function walk(root,visit,base=''){
  for(const item of readdirSync(join(root,base),{withFileTypes:true})){
    if(item.name.startsWith('.'))continue;
    const name=base?base+'/'+item.name:item.name;
    if(item.isDirectory())walk(root,visit,name);
    else {need(item.isFile());visit(name);}
  }
}
function dependencies(temp,delivery,prefix){
  const stage=join(temp,prefix?'checker':'runtime');
  for(const name of ['package.json','package-lock.json'])copy(join(source,prefix,name),join(stage,name));
  const lock=readFileSync(join(stage,'package-lock.json'));
  const {packages}=JSON.parse(lock);
  const bin=dirname(process.execPath);
  const npm=[join(bin,'node_modules/npm/bin/npm-cli.js'),join(bin,'../lib/node_modules/npm/bin/npm-cli.js')]
    .find(file=>existsSync(file));
  need(npm);
  const run=spawnSync(process.execPath,[npm,'ci','--omit=dev','--omit=optional','--ignore-scripts',
    '--no-fund','--no-audit','--no-bin-links'],{cwd:stage,windowsHide:true,stdio:'ignore',timeout:180000});
  if(run.status!==0)throw Object.assign(Error('packaging'),{code:'NPM_CI_FAILED'});
  const installed=[];
  walk(stage,path=>{
    if(!path.startsWith('node_modules/'))return;
    if(/(^|\/)node_modules\/(?:@[^/]+\/)?[^/]+\/package\.json$/.test(path)){
      const location=path.slice(0,-'/package.json'.length);
      const entry=packages[location];
      const metadata=JSON.parse(readFileSync(join(stage,path)));
      need(entry && !entry.dev && !entry.optional && entry.version===metadata.version &&
        entry.integrity && location.endsWith('/'+metadata.name));
      installed.push({name:metadata.name,version:metadata.version,license:entry.license,integrity:entry.integrity});
    }
    need(!/\.(?:pem|pfx|key|exe|dll|node|so)$/i.test(path));
    copy(join(stage,path),join(delivery,prefix,path));
  });
  for(const name of Object.keys(packages[''].dependencies))need(installed.some(d=>d.name===name));
  installed.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  return {lockSha256:sha(lock),installed};
}

export function packageFiles(destination){
  need(typeof destination==='string' && isAbsolute(destination) && !existsSync(destination));
  const parent=dirname(destination);
  mkdirSync(parent,{recursive:true});
  const temp=mkdtempSync(join(parent,'files-stage-'));
  try{
    const delivery=join(temp,'package');
    for(const file of payload)copy(join(source,file),join(delivery,file));
    const runtime=dependencies(temp,delivery,'');
    const checker=dependencies(temp,delivery,'files/checker');
    const files=[];
    walk(delivery,path=>{
      const data=readFileSync(join(delivery,path));
      files.push({path,bytes:data.length,sha256:sha(data)});
    });
    files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
    const manifest=JSON.stringify({schema:1,service:'studio.files',node:'>=24',runtime,checker,files},null,2)+'\n';
    writeFileSync(join(delivery,'inventory.json'),manifest,{flag:'wx'});
    renameSync(delivery,destination);
    return {inventorySha256:sha(manifest),files:files.length,
      runtime:runtime.installed.length,checker:checker.installed.length};
  }finally{
    // Only the private staging tree created by this invocation is disposable.
    rmSync(temp,{recursive:true,force:true,maxRetries:5,retryDelay:200});
  }
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{need(process.argv.length===3);console.log(JSON.stringify(packageFiles(process.argv[2])));}
  catch{console.error('{"error":"package_failed"}');process.exitCode=1;}
}
