// Compare against the trusted copy in the installed kit. Never load candidate code.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve,join} from 'node:path';

const here=fileURLToPath(new URL('.',import.meta.url));
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n').trimEnd()+'\n';
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const lock=JSON.parse(read(join(here,'v1.lock.json')));
const fail=code=>{throw Error(code);};

export function verify({catalog=join(here,'catalog.json'),schemas=resolve(here,'../vendor/schemas')}={}){
  const files={};
  for(const [name,expected] of Object.entries(lock)){
    const bytes=read(name==='catalog.json'?catalog:join(schemas,name));
    if(digest(bytes)!==expected)fail('unapproved_contract');
    files[name]=JSON.parse(bytes);
  }
  return files;
}

export function negotiate(local,remote,requested){
  const versions=['1.0.0','1.1.0'];
  if(!versions.includes(local) || !versions.includes(remote) || local!==remote)fail('unapproved_version');
  const spec=JSON.parse(read(join(here,'catalog.json')));
  if(!Array.isArray(requested) || !requested.length || !requested.includes('login') ||
     new Set(requested).size!==requested.length ||
     requested.some(p=>typeof p!=='string' || !Object.hasOwn(spec.profiles,p)) ||
     (requested.includes('widget') && !requested.includes('events')))fail('unknown_profile');
  return {version:local,profiles:[...requested],wikiEvents:local==='1.1.0' && requested.includes('events')};
}

// Schema differences require explicit publication. Object key order and indentation
// are harmless. A change to an enum, required field or policy is not a patch.
export function compare(trusted,candidate){
  if(!isDeepStrictEqual(trusted,candidate))fail('incompatible_contract');
}

if(process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url){
  try{
    const [, ,candidate,schemas]=process.argv;
    const files=verify();
    if(candidate)compare(files['catalog.json'],JSON.parse(read(candidate)));
    if(schemas)for(const [name,data] of Object.entries(files)){
      if(name!=='catalog.json')compare(data,JSON.parse(read(join(schemas,name))));
    }
    console.log(JSON.stringify({version:files['catalog.json'].version,verified:Object.keys(files)}));
  }catch{console.error('incompatible_contract');process.exitCode=1;}
}
