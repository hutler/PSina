// Consume only an allowlisted COM1 protocol. No guest filesystem is mounted.
import {createHash} from 'node:crypto';
import {readFileSync,statSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';

const [vm,stage,engine,rc,destination]=process.argv.slice(2);
const port=join(vm,'evidence.serial');
if(statSync(port).size>65536)throw Error('serial_overflow');
const records=readFileSync(port,'utf8').split(/\r?\n/).filter(line=>line.startsWith('A09 '));
for(const line of records){
  const failed=/^A09 failed ([a-z0-9_-]{1,112})$/.exec(line);
  if(failed)throw Error('guest_'+failed[1]);
}
const report=records.at(-1);
if(rc!=='0' || !['kvm','tcg'].includes(engine) || !report?.startsWith('A09 report ') ||
   records.filter(line=>/^A09 (before-boot|awaiting-reboot|after-boot|report)/.test(line)).join('\n')!==
   ['A09 before-boot','A09 awaiting-reboot','A09 after-boot',report].join('\n'))
  throw Error('missing_guest_sequence');
let guest;
try {guest=JSON.parse(report.slice('A09 report '.length))}
catch {throw Error('malformed_guest_report')}
const bytes=readFileSync(join(stage,'delivery','manifest.json'));
const manifest=createHash('sha256').update(bytes).digest('hex');
const files=new Map(JSON.parse(bytes).files.map(f=>[f.path,f.sha256]));
const binarySha256=files.get('bin/psina-server.exe'),nodeSha256=files.get('bin/node.exe')??null;
if(!binarySha256 || binarySha256!==files.get('bin/psina.exe'))throw Error('wrong_medium');
const imageSha256=readFileSync(join(vm,'windows.sha256'),'ascii').trim();
const required={phase:'after-boot',os:'win32',version:'1.0.0-rc.1',manifest,bootTested:true,
  bootSource:'LastBootUpTimeUTC',bootChanged:true,app:'running',db:'running',isolated:true,
  automatic:true,live:true,ready:true,signIns:2,sameOwner:true,sameKid:true,
  sameCluster:true,sameLedger:true,sameSnapshot:true,binarySha256,nodeSha256};
if(!Object.entries(required).every(([key,value])=>guest?.[key]===value) ||
   !Array.isArray(guest.repeatedPlan) || guest.repeatedPlan.length)throw Error('invalid_guest_report');
const {beforeBootSha256,afterBootSha256}=guest;
if(beforeBootSha256===afterBootSha256 || ![beforeBootSha256,afterBootSha256,imageSha256]
  .every(s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s)))throw Error('invalid_digests');
const text=JSON.stringify({...required,beforeBootSha256,afterBootSha256,repeatedPlan:[],
  guest:'Windows Server 2022 Standard Evaluation Core x64',imageSha256,network:'loopback_only',engine,
  runtimeInstalled:records.includes('A09 runtime-installed')});
writeFileSync(destination,text+'\n',{flag:'wx'});
console.log(text);
