// Only sanitized evidence is exported. A native response may contain local
// identifiers, filenames or source bytes, so never print the assertion body.
import { createHash } from 'node:crypto';
import { mkdirSync,readFileSync,writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { files } from './products-lab.mjs';
import { potask,lode,smelter,shnir } from './products-native.mjs';

const hash=path=>createHash('sha256').update(readFileSync(path)).digest('hex');
const products={};
const catalog=JSON.parse(readFileSync('scripts/rc/products.json')).products;
const suites={files,potask,lode,smelter,shnir};
const selected=process.argv.slice(2);
if(!selected.every(name=>Object.hasOwn(suites,name)))throw Error('unknown_suite');
for(const [name,run] of Object.entries(suites)){
  if(selected.length && !selected.includes(name))continue;
  try{
    const result=await run();
    if(!result)throw Error('missing_evidence');
    const code=['index','source','sqlite','postgres'].map(part=>hash('activity/products/'+part+'.mjs'));
    if(name==='files'){
      const modules=['authority','server','store','scan','shares','download'].map(part=>hash('files/'+part+'.mjs'));
      products[name]={...result,version:'M19',revision:process.env.GITHUB_SHA,modules,code};
    }else{
      const {revision,version,tree,adapter}=catalog.find(r=>r.product===(name==='potask'?'potaskuha':name));
      const patch=name==='lode'?'core':name==='smelter'?'server':'store';
      products[name]={...result,revision,version,tree,patch:hash(adapter+'/'+patch+'.patch'),
        bridge:hash(adapter+'/bridge.mjs'),code};
    }
    console.log(JSON.stringify({source:name,verified:true}));
  }catch(error){
    const numeric=n=>Number.isSafeInteger(n)?n:undefined;
    const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,10).map(m=>m[1]+':'+m[2]);
    console.error(JSON.stringify({source:name,frames,code:/^[A-Za-z0-9_]{1,32}$/.test(error.code)?error.code:'FAILED',
      expected:numeric(error.expected),actual:numeric(error.actual)}));
    process.exitCode=1;
  }
}
if(!process.exitCode && Object.keys(products).length===5){
  const dir=join(process.env.RUNNER_TEMP,'a20');
  mkdirSync(dir,{recursive:true});
  const report={commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,
    test:'T204-T207',products,psinaSha256:hash('target/debug/psina'+(process.platform==='win32'?'.exe':''))};
  writeFileSync(join(dir,'products.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
}
