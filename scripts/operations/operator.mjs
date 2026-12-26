// Trusted operator process. Do not run these commands under the application role.
import {spawnSync} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {lstatSync,readFileSync,writeFileSync,renameSync,openSync,closeSync,fsyncSync,realpathSync} from 'node:fs';
import {dirname,join,isAbsolute,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {Client} from 'pg';
import {setTimeout as delay} from 'node:timers/promises';

export class Refusal extends Error {}
export function requireState(ok,code){if(!ok)throw new Refusal(code)}
export const sha=data=>createHash('sha256').update(data).digest('hex');
export const digest=value=>sha(JSON.stringify(value));
export const same=(a,b)=>digest(a)===digest(b);
export function bytes(file,limit=1048576){
  const s=lstatSync(file);
  requireState(isAbsolute(file) && s.isFile() &&
    s.nlink===1 && s.size>0 && s.size<=limit,'unsafe_file');
  return readFileSync(file);
}
export function privatePath(file){
  const info=lstatSync(file);
  requireState((info.isFile() || info.isDirectory()) && realpathSync.native(file)===file,'unsafe_path');
  if(process.platform==='win32'){
    const ps=join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
    const cmd=spawnSync(ps,['-NoProfile','-NonInteractive','-Command',String.raw`
      $ErrorActionPreference='Stop'
      $ids=@('S-1-5-18','S-1-5-32-544',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
      $acl=Get-Acl -LiteralPath $env:PSINA_ACL_OBJECT
      if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $ids){exit 1}
      foreach ($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin $ids){exit 1}
      }`],{env:{...process.env,PSINA_ACL_OBJECT:file},windowsHide:true,stdio:'ignore',timeout:15000});
    requireState(cmd.status===0,'unsafe_acl');
  }else requireState(info.uid===process.getuid() && !(info.mode&0o077),'unsafe_permissions');
}
export function save(file,data,replace=false){
  const temp=replace?file+'.'+randomUUID()+'.tmp':file;
  writeFileSync(temp,data,{flag:'wx',flush:true,mode:0o600});
  if(replace)renameSync(temp,file);
  if(process.platform!=='win32'){
    const fd=openSync(dirname(file),'r');
    try{fsyncSync(fd)}finally{closeSync(fd)}
  }
}
export async function connect(profile){
  privatePath(profile.password_file);
  requireState(['psina_local','psina_lab'].includes(profile.user) && profile.name==='postgres' &&
    Number.isInteger(profile.port) && profile.port>0 && profile.port<=65535,'invalid_admin_profile');
  const db=new Client({user:profile.user,database:profile.name,host:'127.0.0.1',port:profile.port,
    password:bytes(profile.password_file).toString().trimEnd(),ssl:false,connectionTimeoutMillis:10000});
  await db.connect();
  return db;
}
export async function fence(db){
  // The target is a dedicated cluster. All writer processes must already have been stopped.
  await db.query('ALTER ROLE psina_app NOLOGIN');
  for(let attempt=0;attempt<30;attempt++){
    const result=await db.query("SELECT FROM pg_stat_activity WHERE usename IN ('psina_app','psina_migrator')");
    if(!result.rowCount)return;
    await delay(100);
  }
  throw new Refusal('writers_still_connected');
}
export async function transaction(db,fn,readOnly=false){
  await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ'+(readOnly?' READ ONLY':''));
  try{
    await db.query("SET LOCAL TIME ZONE 'UTC'; SET LOCAL lock_timeout='10s'; SET LOCAL search_path=pg_catalog");
    const result=await fn();
    await db.query('COMMIT');
    return result;
  }catch(e){await db.query('ROLLBACK');throw e}
}
export async function command(url,commands){
  if(!process.argv[1] || url!==pathToFileURL(resolve(process.argv[1])).href)return;
  let db;
  try{
    const [action,file,...extra]=process.argv.slice(2);
    requireState(!extra.length && file && Object.hasOwn(commands,action),'usage');
    privatePath(file);
    const c=JSON.parse(bytes(file));
    if(action!=='verify')db=await connect(c.admin);
    console.log(JSON.stringify(await commands[action](db,c)));
  }catch(e){
    console.error(JSON.stringify({error:e instanceof Refusal?e.message:'operation_failed'}));
    process.exitCode=1;
  }finally{await db?.end()}
}
