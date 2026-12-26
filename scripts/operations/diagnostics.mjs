// Local operator output. Never include a DB row, exception, label or file path.
import {X509Certificate} from 'node:crypto';
import {existsSync} from 'node:fs';
import {request} from 'node:https';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {gzipSync} from 'node:zlib';
import {setTimeout as delay} from 'node:timers/promises';
import {Client} from 'pg';
import {verifiedBackupTime} from './backup.mjs';
import {bytes,privatePath,requireState,save} from './operator.mjs';

const read=file=>JSON.parse(bytes(file));
const counters=['logins','login_failures_15m','decisions','machine_events','adapters',
  'offline','pending','withdrawal_ms','logout_pending','logout_ms','rotations'];

export async function metrics(db){
  const row=(await db.query('SELECT psina.operational_metrics() AS value')).rows[0].value;
  const result={};
  for(const name of counters){
    requireState(Number.isSafeInteger(row[name]) && row[name]>=0,'invalid_counter');
    result[name]=row[name];
  }
  return result;
}

function probe(s,path){
  return new Promise(resolve=>{
    const port=Number(s.listen.split(':').at(-1));
    const req=request({hostname:s.server_name,port,path,method:'GET',ca:bytes(s.ca_file),
      minVersion:'TLSv1.3',agent:false,signal:AbortSignal.timeout(2500)},res=>{
      res.resume();
      resolve(res.statusCode===200);
    });
    req.on('error',()=>resolve(false));
    req.end();
  }).catch(()=>false);
}

function clock(file,now){
  if(!file)return null;
  try{
    const s=read(file);
    if(Object.keys(s).length!==3 || s.trusted!==true ||
      ![s.observed_ms,s.reference_ms].every(n=>Number.isSafeInteger(n)&&n>=0) ||
      now<s.observed_ms || now-s.observed_ms>90000)return null;
    return s.observed_ms-s.reference_ms;
  }catch{return null}
}

export async function inspect(db,c,now=Date.now()){
  const server=read(c.server),alerts=[];
  const [live,ready,data]=await Promise.all([probe(server,'/livez'),probe(server,'/readyz'),
    metrics(db).catch(()=>null)]);
  if(!live)alerts.push('process_down');
  if(!ready)alerts.push('not_ready');
  if(!data)alerts.push('database_unavailable');
  if(data?.offline)alerts.push('adapter_offline');
  if(data?.withdrawal_ms>=10000)alerts.push('withdrawal_overdue');
  if(data?.logout_ms>=10000)alerts.push('logout_overdue');
  const driftMs=clock(server.time_reference_file,now);
  if(!server.time_reference_file)alerts.push('time_unmonitored');
  else if(driftMs===null || Math.abs(driftMs)>60000)alerts.push('time_untrusted');
  let backupAgeMs=null;
  try{
    const at=verifiedBackupTime(c);
    if(Number.isSafeInteger(at) && now>=at)backupAgeMs=now-at;
  }catch{/* unverified */}
  if(backupAgeMs===null)alerts.push('backup_unverified');
  else if(backupAgeMs>86400000)alerts.push('backup_overdue');
  let tlsSeconds=null;
  try{
    const files=[server.certificate_file,server.ca_file,server.adapter_ca_file,...(c.peerCerts??[])].filter(Boolean);
    const expires=files.map(file=>{
      const cert=new X509Certificate(bytes(file));
      requireState(cert.validFromDate.getTime()<=now,'not_yet_valid');
      return cert.validToDate.getTime();
    });
    tlsSeconds=Math.floor((Math.min(...expires)-now)/1000);
  }catch{/* unreadable */}
  if(tlsSeconds===null || tlsSeconds<=0)alerts.push('certificate_invalid');
  else if(tlsSeconds<30*86400)alerts.push('certificate_expiring');
  if(c.rotation && ['tls','signing','adapter'].some(kind=>{
    const file=c.rotation+'.'+kind;
    if(!existsSync(file))return false;
    try{return read(file).ok!==true}catch{return true}
  }))alerts.push('rotation_failed');
  return {at:now,live,ready,database:!!data,metrics:data,driftMs,backupAgeMs,tlsSeconds,alerts};
}

export async function archive(db,c,file){
  const result=await inspect(db,c);
  save(file,gzipSync(JSON.stringify(result)));
  return result;
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{
    const [mode,file,out,...extra]=process.argv.slice(2);
    requireState(['status','watch','archive'].includes(mode) && !extra.length &&
      (mode==='archive')===!!out,'usage');
    privatePath(file);
    const c=read(file),p=c.monitor;
    privatePath(p.password_file);
    requireState(['psina_migrator','psina_monitor'].includes(p.user) &&
      Number.isInteger(p.port) && p.port>0,'monitor_profile');
    do{
      const db=new Client({user:p.user,database:p.name,host:'127.0.0.1',port:p.port,
        password:bytes(p.password_file).toString().trimEnd(),connectionTimeoutMillis:2500,
        statement_timeout:2500,query_timeout:3000});
      db.on('error',()=>{});
      try{
        const conn=await db.connect().then(()=>db,()=>null);
        const result=out?await archive(conn,c,out):await inspect(conn,c);
        console.log(JSON.stringify(result));
        process.exitCode=result.alerts.length?2:0;
      }finally{await db.end().catch(()=>{})}
      if(mode==='watch')await delay(2000);
    }while(mode==='watch');
  }catch{
    console.error('{"error":"diagnostics_failed"}');
    process.exitCode=1;
  }
}
