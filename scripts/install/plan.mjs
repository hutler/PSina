// Trusted copy only. No package imports and no writes on this path.
import {createHash,X509Certificate} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {accessSync,constants,existsSync,lstatSync,readFileSync,realpathSync,statfsSync} from 'node:fs';
import {createServer,isIPv4} from 'node:net';
import {networkInterfaces} from 'node:os';
import {dirname,join,resolve,relative,isAbsolute,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {request} from 'node:https';

export const windows=process.platform==='win32';
export const root=windows?'C:\\Program Files\\PSina':'/srv/psina';
export const trust=dirname(fileURLToPath(new URL('../verify.mjs',import.meta.url)));
export const phases=['claimed','files','cluster','database','configured','ready','removed'];
export const sha=data=>createHash('sha256').update(data).digest('hex');
export const digest=value=>sha(JSON.stringify(value));
export const binary=base=>join(base,'bin',windows?'psina-server.exe':'psina-server');
export const stateFile=join(root,'state.json');
export const payload=join(root,'payload');
export const check=(ok,message)=>{if(!ok)throw Error(message)};
const outside=(a,b)=>{
  const rel=relative(a,b);
  return isAbsolute(rel)||rel==='..'||rel.startsWith('..'+sep);
};

export function local(path,dir=false) {
  check(typeof path==='string' && isAbsolute(path) && resolve(path)===path &&
    (!windows || /^[A-Z]:\\[^:]+$/i.test(path)),'invalid_path');
  const st=lstatSync(path);
  check((dir?st.isDirectory():st.isFile()&&st.nlink===1) &&
    realpathSync.native(path)===path,'unsafe_path');
  return st;
}
function json(path) {
  check(local(path).size<65536,'invalid_config');
  return JSON.parse(readFileSync(path,'utf8'));
}
export function run(exe,args,code) {
  const cmd=spawnSync(exe,args,{encoding:'utf8',timeout:120000,windowsHide:true,
    stdio:['ignore','pipe','pipe']});
  if(cmd.status!==0) {
    const reason=/^psina: ([a-z_]+)\s*$/.exec(cmd.stderr??'')?.[1];
    throw Error(reason||code);
  }
  return cmd.stdout;
}
export function verify(base,version) {
  const key=join(trust,'release.spki.der');
  const cmd=spawnSync(process.execPath,[join(trust,'verify.mjs'),base,key,version],
    {encoding:'utf8',windowsHide:true,timeout:180000});
  if(cmd.status!==0){
    let reason;
    try{reason=JSON.parse(cmd.stderr).reason}catch{}
    throw Error(reason||'verification_failed');
  }
  const proof=JSON.parse(cmd.stdout);
  check(proof.verified && proof.version===version,'verification_failed');
  return {...proof,keySha256:sha(readFileSync(key))};
}
export function validate(c) {
  check(c && Object.keys(c).filter(k=>k!=='integration').sort().join(',')==='bundle,dbPort,host,port,root,serverName,tls,version'
    && c.root===root && c.version==='1.0.0-rc.1','invalid_config');
  check([c.port,c.dbPort].every(v=>Number.isSafeInteger(v)&&v>=1024&&v<=65535)
    && c.port!==c.dbPort,'invalid_ports');
  if(Object.hasOwn(c,'integration')){
    const i=c.integration;
    check(i && Object.keys(i).sort().join(',')==='adapterCA,adapterPort','invalid_integration');
    check(Number.isSafeInteger(i.adapterPort) && i.adapterPort>=1024 && i.adapterPort<=65535 &&
      ![c.port,c.dbPort].includes(i.adapterPort),'invalid_ports');
    check(local(i.adapterCA).size<=1048576 && outside(i.adapterCA,root) &&
      outside(i.adapterCA,c.bundle),'invalid_adapter_ca');
    const pem=readFileSync(i.adapterCA,'utf8');
    check(/^-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(pem) &&
      new X509Certificate(pem).ca,'invalid_adapter_ca');
  }
  check(typeof c.host==='string' && isIPv4(c.host) &&
    Object.values(networkInterfaces()).flat().some(x=>x.address===c.host),'invalid_address');
  check(typeof c.serverName==='string' && c.serverName.length<=253 &&
    c.serverName.split('.').every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)),'invalid_server_name');
  for(const path of [c.bundle,c.tls,trust]){
    local(path,true);
    check(outside(path,root)&&outside(root,path),'overlapping_paths');
  }
  check(outside(c.bundle,c.tls)&&outside(c.tls,c.bundle)&&outside(c.bundle,trust)
    && outside(trust,c.bundle),'overlapping_paths');
}
function machine() {
  const id=windows?run(join(process.env.SystemRoot,'System32','reg.exe'),
    ['query','HKLM\\SOFTWARE\\Microsoft\\Cryptography','/v','MachineGuid'],'machine_id_unavailable')
    .match(/REG_SZ\s+([-a-f0-9]+)/i)?.[1]:readFileSync('/etc/machine-id','utf8').trim();
  check(/^[-a-f0-9]{32,36}$/i.test(id),'machine_id_unavailable');
  return sha(id);
}
export function available(host,port) {
  return new Promise((ok,fail)=>{
    const listener=createServer();
    listener.once('error',()=>fail(Error('port_unavailable')));
    listener.listen({host,port,exclusive:true},()=>listener.close(ok));
  });
}
export async function health(c,kind) {
  const ca=readFileSync(join(c.tls,'ca.pem'));
  return new Promise(resolve=>{
    const req=request({host:c.host,port:c.port,servername:isIPv4(c.serverName)?'':c.serverName,
      path:'/'+kind+'z',ca,agent:false,rejectUnauthorized:true,signal:AbortSignal.timeout(4500)},res=>{
      let text='';
      res.on('data',s=>{text+=s;if(text.length>1024)req.destroy()});
      res.on('error',()=>resolve(false));
      res.on('end',()=>{try{resolve(res.statusCode===200 && JSON.parse(text)[kind]===true)}catch{resolve(false)}});
    });
    req.on('error',()=>resolve(false));
    req.end();
  });
}

export function snapshot(c) {
  const names=['admin/local.json','admin/db.json','admin/migrator','db/initpw','app/server.json',
    'app/runtime','app/factors','app/ca.pem','app/cert.pem','app/key.pem'];
  if(c.integration)names.push('app/adapter-ca.pem');
  if(c.kid)names.push('app/signing/'+c.kid+'.pk8');
  return digest(names.map(name=>{
    const path=join(root,name);
    check(local(path).size<=1048576,'invalid_file');
    return [name,sha(readFileSync(path))];
  }));
}
export function next(phase,goal,services) {
  if(goal==='status')return [];
  if(goal==='remove'){
    check(['ready','removed','configured','database'].includes(phase),'not_installed');
    return phase==='removed'?[]:['remove'];
  }
  if(goal==='restart'){
    check(phase==='ready','not_installed');
    return ['restart'];
  }
  check(goal==='install','invalid_goal');
  if(phase==='ready' && services.app==='running' && services.db==='running' && services.automatic)return [];
  if(['ready','removed'].includes(phase))return ['start-db','start-app'];
  return ['claim','files','init','start-db','configure','start-app'].slice(phases.indexOf(phase)+1);
}

export async function plan(file,goal,platform) {
  const settings=json(file);
  validate(settings);
  const c={...settings,keyPath:join(settings.tls,'key.pem'),owned:existsSync(stateFile)};
  const proof=verify(c.bundle,c.version);
  if(existsSync(root)){
    local(root,true);
    check(c.owned,'unmanaged_directory');
  }
  const last=c.owned?json(stateFile):null;
  c.phase=last?.phase??'absent';
  check(c.owned?phases.includes(c.phase):goal==='install','unknown_installation');
  const services=platform('inspect',c);
  const cert=join(c.tls,'cert.pem'),ca=join(c.tls,'ca.pem');
  for(const path of [cert,c.keyPath,ca]){
    const stat=local(path);
    check(stat.size<=1048576,'invalid_tls');
    if(!windows && path===c.keyPath)check(stat.uid===0 && !(stat.mode&0o077),'secret_permissions');
  }
  const identity={machine:machine(),...proof,settings,certificate:sha(readFileSync(cert)),ca:sha(readFileSync(ca))};
  if(c.integration)identity.adapterCA=sha(readFileSync(c.integration.adapterCA));
  const binding=digest(identity);
  check(!last || last.binding===binding,'installation_mismatch');
  if(last && c.phase!=='claimed'){
    local(payload,true);
    check(verify(payload,c.version).manifestSha256===proof.manifestSha256,'installed_payload_changed');
    for(const dir of ['app','admin','db'])local(join(root,dir),true);
    check(snapshot(last)===last.snapshot,'installed_files_changed');
    if(c.phase!=='files'){
      local(join(root,'db','data'),true);
      check(readFileSync(join(root,'db','data','PG_VERSION'),'utf8').trim()==='18','cluster_missing');
    }
  }
  run(binary(c.bundle),['check-tls',c.serverName,cert,c.keyPath,ca],'tls_check_failed');
  const parent=dirname(root);
  local(parent,true);
  accessSync(parent,constants.W_OK);
  const fs=statfsSync(parent,{bigint:true});
  const total=JSON.parse(readFileSync(join(c.bundle,'manifest.json'))).files.reduce((n,f)=>n+BigInt(f.size),0n);
  const required=(c.owned && c.phase!=='claimed'?0n:total)+268435456n;
  if(!['remove','status'].includes(goal))check(fs.bavail*fs.bsize>=required,'insufficient_space');
  if(goal==='install'){
    if(services.app!=='running'){
      await available(c.host,c.port);
      if(c.integration)await available(c.host,c.integration.adapterPort);
    }
    if(services.db!=='running')await available('127.0.0.1',c.dbPort);
  }
  const steps=next(c.phase,goal,services);
  const intent={...identity,goal,phase:c.phase,generation:last?.generation??0,services,
    minimumFreeBytes:Number(required),steps};
  return {c,last,binding,report:{...intent,planId:digest(intent)}};
}
