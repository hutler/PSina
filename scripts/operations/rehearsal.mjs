// Disposable A15 fixture only. Source and target never listen simultaneously.
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {mkdirSync,mkdtempSync,realpathSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {withPostgres} from '../lab-pg.mjs';
import {bytes,requireState as need,save} from './operator.mjs';
import {run,supervised} from './launch.mjs';
import {record} from './backup.mjs';
import {catalogue,restore} from './recovery.mjs';

export function restricted(path){
  const dir=realpathSync.native(path);
  if(process.platform==='win32'){
    const ps=join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
    const result=spawnSync(ps,['-NoProfile','-NonInteractive','-Command',`
      $ErrorActionPreference='Stop'
      $user=[Security.Principal.WindowsIdentity]::GetCurrent().User
      $acl=Get-Acl -LiteralPath $env:PSINA_FIXTURE
      $acl.SetAccessRuleProtection($true,$false)
      foreach($id in @($user.Value,'S-1-5-18','S-1-5-32-544')){
        $sid=[Security.Principal.SecurityIdentifier]::new($id)
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.SetAccessRule($rule)
      }
      Set-Acl -LiteralPath $env:PSINA_FIXTURE -AclObject $acl
    `],{env:{...process.env,PSINA_FIXTURE:dir},windowsHide:true,stdio:'ignore',timeout:15000});
    need(result.status===0,'test_acl');
  }
  return dir;
}
export async function vault(test){
  const dir=restricted(mkdtempSync(join(tmpdir(),'psina-a15-')));
  try{
    const archive=join(dir,'archive'),keyFile=join(dir,'master'),authority=join(dir,'witness','head');
    mkdirSync(archive,{mode:0o700});
    mkdirSync(join(dir,'witness'),{mode:0o700});
    save(keyFile,randomBytes(32));
    return await test({archive,keyFile,authority},dir);
  }finally{rmSync(dir,{recursive:true,force:true,maxRetries:5,retryDelay:200})}
}
export async function disconnect(db){
  await Promise.all([db.app.end(),db.migrator.end()]);
}
async function reconnect(db){
  db.app=await db.connect('psina_app',db.appPassword);
  db.migrator=await db.connect('psina_migrator',db.migratorPassword);
}
export async function provision(db,binary){
  await disconnect(db);
  const root=restricted(db.root);
  const migration=join(root,'restore-migration.json'),runtime=join(root,'restore-runtime');
  const password_file=join(root,'restore-migrator');
  save(password_file,db.migratorPassword);
  save(runtime,db.appPassword);
  save(migration,JSON.stringify({name:'postgres',port:db.port,password_file}));
  run(binary,['migrate',migration]);
  return {migration,runtime,target:join(root,'recovered')};
}
export async function rehearse(lab,{afterBackup,verify,resume=false,negative}={}){
  return vault(async location=>{
    const {db,service,base,adapterBase}=lab;
    const c={...location,server:join(db.root,'server.json')};
    const settings=JSON.parse(bytes(c.server));
    // Retain actual registered issuer and adapter endpoints even in labs with dynamic ports.
    settings.listen=new URL(base).host;
    if(adapterBase)settings.adapter_listen=new URL(adapterBase).host;
    c.server=join(db.root,'rehearsal-server.json');
    save(c.server,JSON.stringify(settings));
    c.timeReference=settings.time_reference_file;
    const backup=await record(db.admin,c);
    await afterBackup?.(c);
    await record(db.admin,c,'checkpoint');
    const start=Date.now();
    await lab.shutdown();
    await disconnect(db);
    try{
      c.approval=(await catalogue(db.admin)).approval;
      const seal=await record(db.admin,c,'seal');
      return await withPostgres(async fresh=>{
        const target={...c,...await provision(fresh,service)};
        await negative?.(fresh,target);
        const result=await restore(fresh.admin,target);
        await reconnect(fresh);
        return supervised(service,result.server,async live=>{
          need(live.base===base && (!adapterBase || live.adapterBase===adapterBase),'changed_origin');
          await verify?.({...live,db:fresh});
          const {server,...report}=result;
          return {...report,backupAt:backup.at,confirmedAt:seal.at,rtoMs:Date.now()-start};
        });
      });
    }finally{
      if(resume){
        await db.admin.query('ALTER ROLE psina_app LOGIN');
        await reconnect(db);
        await lab.restart();
        need(lab.base===base && lab.adapterBase===adapterBase,'lab_requires_stable_ports');
      }
    }
  });
}
