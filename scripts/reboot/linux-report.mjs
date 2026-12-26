// Read the first sector(s) of the scratch disk as inert text. Never mount guest data.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
const [vm,medium,engine,rc,destination]=process.argv.slice(2);
const raw=readFileSync(join(vm,'report.raw')).subarray(0,4096);
let guest;
try {
  guest=JSON.parse(raw.subarray(0,raw.indexOf(10)).toString());
} catch {
  throw Error('missing_guest_report');
}
if(/^[a-z0-9_-]{1,100}$/.test(guest?.failure??''))throw Error('guest_'+guest.failure);
const bytes=readFileSync(join(medium,'delivery','manifest.json'));
const manifest=createHash('sha256').update(bytes).digest('hex');
const files=new Map(JSON.parse(bytes).files.map(f=>[f.path,f.sha256]));
const binarySha256=files.get('bin/psina-server'),nodeSha256=files.get('bin/node')??null;
if(!binarySha256 || binarySha256!==files.get('bin/psina'))throw Error('wrong_medium');
const imageSha256=readFileSync(join(vm,'image.sha256'),'ascii').slice(0,64);
const required={phase:'after-boot',os:'linux',version:'1.0.0-rc.1',manifest,bootTested:true,
  bootSource:'boot_id',bootChanged:true,app:'running',db:'running',isolated:true,
  automatic:true,live:true,ready:true,signIns:2,sameOwner:true,sameKid:true,
  sameCluster:true,sameLedger:true,sameSnapshot:true,binarySha256,nodeSha256};
if(rc!=='0' || !['kvm','tcg'].includes(engine) ||
    !Object.entries(required).every(([key,value])=>guest?.[key]===value) ||
    !Array.isArray(guest.repeatedPlan) || guest.repeatedPlan.length)throw Error('invalid_guest_report');
const {beforeBootSha256,afterBootSha256}=guest;
if(beforeBootSha256===afterBootSha256 || ![beforeBootSha256,afterBootSha256,imageSha256]
  .every(s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s)))throw Error('invalid_digests');
// Export a fresh, allowlisted record only. No raw image, logs or guest-supplied fields.
const report={...required,beforeBootSha256,afterBootSha256,repeatedPlan:[],
  guest:'Ubuntu 24.04 x64',imageSha256,network:'loopback_only',engine};
const text=JSON.stringify(report);
writeFileSync(destination,text+'\n',{flag:'wx'});
console.log(text);
