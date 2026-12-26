// PSina host only. Uses one fresh PostgreSQL cluster, never an operator's database.
import {execFile,spawn,spawnSync} from 'node:child_process';
import {promisify} from 'node:util';
import {randomBytes,randomUUID} from 'node:crypto';
import {once} from 'node:events';
import {mkdirSync,readFileSync,unlinkSync,writeFileSync} from 'node:fs';
import {cpus,freemem,totalmem,release,version} from 'node:os';
import {join,resolve,dirname} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {withPostgres} from '../lab-pg.mjs';
import {restricted} from '../operations/rehearsal.mjs';
import {privatePath} from '../operations/operator.mjs';
import {check,guarded,isMain,profiles,read,save,sha,stream} from './common.mjs';
import {seed,census} from './fixture.mjs';

const win=process.platform==='win32';
const suffix=win?'.exe':'';
const debug=resolve(process.env.CARGO_TARGET_DIR||'target','debug');
function run(bin,...args){
  const cmd=spawnSync(bin,args,{stdio:'ignore',timeout:60000,windowsHide:true});
  check(cmd.status===0,'node_setup_failed');
}
async function rss(pid){
  if(!win)return Number(/^VmRSS:\s*(\d+) kB$/m.exec(readFileSync('/proc/'+pid+'/status','utf8'))?.[1])*1024;
  const ps=join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const r=await promisify(execFile)(ps,['-NoProfile','-NonInteractive','-Command','(Get-Process -Id '+pid+').WorkingSet64'],
    {windowsHide:true,encoding:'utf8',timeout:12000});
  return Number(r.stdout.trim());
}
async function host(db,c,root,callback){
  const localRun=!!callback;
  check(localRun?['smoke','hosted'].includes(c.mode):['main','soak'].includes(c.mode),'wrong_profile');
  const profile=profiles[c.mode];
  const binary=localRun?(process.env.PSINA_LOAD_BINARY || join(debug,'psina'+suffix)):c.binary;
  const binarySha256=sha(readFileSync(binary));
  check(localRun || binarySha256===c.binarySha256,'unexpected_binary');
  const runId=randomUUID();
  const local=(name,data)=>{
    const file=join(root,name);
    writeFileSync(file,data,{flag:'wx',mode:0o600});
    return file;
  };
  if(localRun){
    const tls=join(root,'tls');
    run(join(debug,'examples','lab-cert'+suffix),tls);
    Object.assign(c,{bind:'127.0.0.1',name:'127.0.0.1',ca:join(tls,'ca.pem'),cert:join(tls,'cert.pem'),
      key:join(tls,'key.pem'),adapterCa:join(tls,'adapter-ca.pem'),clientCert:join(tls,'a-cert.pem'),
      clientKey:join(tls,'a-key.pem')});
  }else{
    check(/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(c.bind) &&
      /^[a-z0-9.-]+$/.test(c.name) && c.ssd===true && c.dedicated===true,'dedicated_private_host_required');
    privatePath(dirname(c.handoff));
    privatePath(c.key);
  }
  const database={port:db.port,name:'postgres',password_file:local('runtime',db.appPassword)};
  const factorKey=randomBytes(32);
  const server=local('server.json',JSON.stringify({database,listen:c.bind+':0',adapter_listen:c.bind+':0',
    adapter_ca_file:c.adapterCa,server_name:c.name,ca_file:c.ca,certificate_file:c.cert,
    private_key_file:c.key,oidc_key_dir:join(root,'keys'),factor_key_file:local('factors',factorKey)}));
  const migration=local('migration.json',JSON.stringify({...database,password_file:local('migrator',db.migratorPassword)}));
  run(binary,'migrate',migration);
  run(binary,'oidc-key',migration,join(root,'keys'),'init');
  const fixture=await seed(db.admin,factorKey,readFileSync(c.clientCert));
  const child=spawn(binary,['serve',server,'--supervised'],{windowsHide:true});
  child.stdin.on('error',()=>{});
  const stopped=once(child,'close').catch(()=>[1]);
  const records=stream(join(c.out,'telemetry.ndjson'));
  let leaked=false,tail='',published=false;
  const watch=text=>{
    const line=tail+text;
    if([fixture.password,fixture.clientSecret,db.appPassword,db.migratorPassword,...fixture.seeds,'PRIVATE KEY']
      .some(secret=>line.includes(secret)))leaked=true;
    tail=line.slice(-256);
  };
  child.stderr.setEncoding('utf8').on('data',watch);
  try{
    const first=await new Promise((ok,fail)=>{
      let text='';
      const timer=setTimeout(()=>fail(Error('startup_timeout')),30000);
      child.stdout.setEncoding('utf8').on('data',function start(chunk){
        text+=chunk;
        if(text.includes('\n')){
          child.stdout.off('data',start);
          child.stdout.on('data',watch);
          clearTimeout(timer);
          ok(text.split('\n')[0]);
        }
      });
      stopped.then(()=>{clearTimeout(timer);fail(Error('server_exited'))});
    });
    const output=JSON.parse(first);
    const origin=listen=>{
      check(listen.startsWith(c.bind+':'),'unexpected_listener');
      return 'https://'+c.name+':'+listen.split(':').at(-1);
    };
    const ticket={runId,binarySha256,mode:c.mode,...fixture,
      issuer:origin(output.listening),adapter:origin(output.adapter_listening),
      caSha256:sha(readFileSync(c.ca)),peerSha256:sha(readFileSync(c.clientCert))};
    const start=Date.now(),clock=performance.now();
    const identity=(await db.admin.query('SELECT pg_postmaster_start_time()::text AS boot')).rows[0].boot;
    let last=-Infinity,drained=false;
    const sample=async()=>{
      const {rows:[q]}=await db.admin.query(`SELECT pg_postmaster_start_time()::text AS boot,
        (SELECT count(*)::int FROM psina.adapter_streams WHERE last_ack<sequence) AS pending,
        (SELECT count(*)::int FROM psina.logout_queue WHERE ack_at IS NULL) AS logout,
        (SELECT round(extract(epoch FROM ack_at-queued_at)*1000)::int FROM psina.adapter_events
          WHERE reason='oidc_grants' AND ack_at IS NOT NULL ORDER BY sequence DESC LIMIT 1) AS delivery`);
      check(q.boot===identity && child.exitCode===null && !child.signalCode,'unexpected_restart');
      const processBytes=await rss(child.pid);
      check(processBytes>0,'rss_unavailable');
      records.add({at:Date.now(),elapsedMs:Math.round(performance.now()-clock),processBytes,
        hostBytes:totalmem()-freemem(),pending:q.pending,logout:q.logout,deliveryMs:q.delivery});
      last=performance.now();
      drained=q.delivery!==null && !q.pending && !q.logout;
    };
    await sample();
    const metadata={runId,binarySha256,mode:c.mode,os:process.platform,kernel:release(),arch:process.arch,
      platform:win?version():readFileSync('/etc/os-release','utf8').match(/^PRETTY_NAME="(.*)"$/m)?.[1],
      cpu:cpus().length,totalBytes:totalmem(),ssd:!localRun && c.ssd,dedicated:!localRun,
      revision:process.env.GITHUB_SHA||c.revision||null,counts:await census(db.admin),start};
    if(localRun){
      let sampler=Promise.resolve(),monitorError;
      const timer=setInterval(()=>{
        sampler=sampler.then(sample).catch(e=>{monitorError=e});
      },30000);
      try{await callback({...c,ticket})}
      finally{clearInterval(timer);await sampler}
      if(monitorError)throw monitorError;
      await sample();
    }else{
      save(c.handoff,ticket);
      published=true;
      console.log(JSON.stringify({ready:true,runId}));
      const until=clock+(profile.warmup+profile.duration+1800)*1000;
      while(performance.now()<until && !drained){
        await delay(1000);
        const {rowCount}=await db.admin.query(`SELECT FROM psina.adapter_events WHERE reason='oidc_grants'
          AND ack_at IS NOT NULL LIMIT 1`);
        if(rowCount || performance.now()-last>=29000)await sample();
        check(child.exitCode===null && !child.signalCode,'unexpected_restart');
      }
    }
    check(drained,'queue_not_drained');
    // The generator finishes with a post-ack read using the revoked token.
    if(!localRun){await delay(5000);await sample()}
    const counts=await census(db.admin);
    const {rows:[{logins}]}=await db.admin.query("SELECT count(*)::int AS logins FROM psina.auth_events WHERE action='login'");
    check(binarySha256===sha(readFileSync(binary)),'binary_changed');
    save(join(c.out,'node.json'),{...metadata,counts,logins,leaked,drained,appRestarts:0,dbRestarts:0,stop:Date.now()});
  }finally{
    const timer=setTimeout(()=>child.kill(),10000);
    child.stdin.end();
    const [exit]=await stopped;
    clearTimeout(timer);
    records.close();
    if(published)unlinkSync(c.handoff);
    check(exit===0,'abnormal_exit');
  }
}
export async function serve(c,smoke){
  mkdirSync(c.out,{mode:0o700});
  await withPostgres(db=>{
    // Apply the owner ACL to an empty workspace, never to the live database tree.
    const workspace=join(db.root,'load');
    mkdirSync(workspace,{mode:0o700});
    return host(db,c,restricted(workspace),smoke);
  });
}
if(isMain(import.meta.url))await guarded(()=>serve(read(process.argv[2])));
