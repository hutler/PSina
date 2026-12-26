import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {restricted} from './operations/rehearsal.mjs';
import {mkdirSync,readFileSync,writeFileSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {gunzipSync} from 'node:zlib';
import {setTimeout as delay} from 'node:timers/promises';
import {withAdapters} from './adapter-lab.mjs';
import {peer} from './mtls.mjs';
import {record} from './operations/backup.mjs';
import {inspect,archive} from './operations/diagnostics.mjs';
import {save} from './operations/operator.mjs';
import {adapter} from './operations/rotation.mjs';

await withAdapters(async({lab,db,artist,a,b,request,read})=>{
  const root=realpathSync.native(db.root);
  const dir=name=>{
    const path=join(root,name);
    mkdirSync(path,{mode:0o700});
    return restricted(path);
  };
  const secret=dir('private');
  const c={archive:dir('archives'),authority:join(dir('control'),'head'),keyFile:join(secret,'key'),
    server:join(root,'server.json'),rotation:join(root,'receipt'),peerCerts:[join(root,'tls','a-cert.pem')]};
  save(c.keyFile,randomBytes(32));
  const file=join(root,'sample');
  const sample=(offset=0,age=0)=>{
    const observed_ms=Date.now()-age;
    save(file,JSON.stringify({observed_ms,reference_ms:observed_ms+offset,trusted:true}),true);
  };
  await lab.shutdown();
  const settings=JSON.parse(readFileSync(c.server));
  save(c.server,JSON.stringify({...settings,time_reference_file:file}),true);
  sample();
  await lab.restart();
  await request('diagnostics',read,[a]);
  await a.client.sync();
  const login=()=>lab.client('diagnostics').post('login',{login:artist.login,password:'wrong-password',code:'000000'});
  assert.equal((await login()).status,403);
  const {at}=await record(db.admin,c);
  await a.client.sync();
  await b.client.sync();
  const initial=await inspect(db.migrator,c);
  assert.deepEqual(initial.alerts,[]);
  assert.ok(initial.metrics.login_failures_15m>0 && initial.metrics.logins>0 && initial.metrics.decisions>0);
  assert.ok(initial.tlsSeconds>0 && initial.metrics.adapters===2 && initial.database);
  assert.ok((await inspect(db.migrator,c,at+86400001)).alerts.includes('backup_overdue'));
  await assert.rejects(db.app.query('SELECT psina.operational_metrics()'));
  await assert.rejects(db.app.query("SELECT psina.rotate_adapter('invalid','invalid','invalid')"));
  const rotate={...c,installation:a.installation,expected:peer(lab,'b').fingerprint,
    certificate:join(root,'tls','d-cert.pem')};
  await assert.rejects(adapter(db.migrator,rotate));
  sample(60001);
  const bad=await inspect(db.migrator,c);
  assert.ok(bad.live && !bad.ready && bad.alerts.includes('time_untrusted') && bad.alerts.includes('rotation_failed'));
  const check=async()=>{
    assert.equal((await login()).status,503);
    assert.equal((await peer(lab,'a').post(a.installation,{action:'poll'})).status,503);
  };
  await check();
  sample(0,90001);
  await check();
  save(file,'{}',true);
  await check();
  sample(60000);
  assert.equal((await login()).status,403);
  sample();
  a.online=false;
  await delay(10100);
  await b.client.sync();
  const out=join(root,'report.gz');
  const report=await archive(db.migrator,c,out);
  assert.ok(report.alerts.includes('adapter_offline') && report.metrics.offline===1);
  const raw=gunzipSync(readFileSync(out)).toString();
  assert.deepEqual(JSON.parse(raw),report);
  for(const forbidden of [artist.id,artist.login,artist.password,artist.seed,db.appPassword,
    db.migratorPassword,a.installation,a.input.access_token,root,'PRIVATE KEY']){
    assert.ok(!raw.includes(forbidden),'unsafe diagnostic field');
  }
  a.online=true;
  await a.client.sync();
  assert.equal((await inspect(db.migrator,c)).metrics.offline,0);
  const migration=join(secret,'migration.json');
  const password_file=join(secret,'migration-key');
  save(password_file,db.migratorPassword);
  save(migration,JSON.stringify({name:'postgres',port:db.port,password_file}));
  const monitor={user:'psina_monitor',password_file:join(secret,'monitor-key'),name:'postgres',port:db.port};
  const pass=randomBytes(32).toString('hex');
  save(monitor.password_file,pass);
  await db.admin.query("CREATE ROLE psina_monitor LOGIN PASSWORD '"+pass+"';"+
    "GRANT USAGE ON SCHEMA psina TO psina_monitor;"+
    "GRANT EXECUTE ON FUNCTION psina.operational_metrics() TO psina_monitor");
  const config=join(secret,'operator.json');
  save(config,JSON.stringify({...rotate,migration,expected:peer(lab,'a').fingerprint,monitor}));
  function cli(tool,...args){
    const r=spawnSync(process.execPath,['scripts/operations/'+tool+'.mjs',...args],{
      timeout:60000,windowsHide:true,encoding:'utf8'});
    assert.equal(r.status,0,tool+' '+args[0]);
    return JSON.parse(r.stdout);
  }
  assert.equal(cli('rotation','adapter',config).fingerprint,peer(lab,'d').fingerprint);
  const snapshot={action:'snapshot',schema_version:1};
  assert.equal((await peer(lab,'a').post(a.installation,snapshot)).status,403);
  assert.equal((await peer(lab,'d').post(a.installation,snapshot)).status,200);
  sample();
  await b.client.sync();
  const packed=join(secret,'diagnostics.gz');
  const healthy=cli('diagnostics','archive',config,packed);
  assert.equal(healthy.metrics.rotations,1);
  assert.deepEqual(healthy.alerts,[]);
  assert.deepEqual(JSON.parse(gunzipSync(readFileSync(packed))),healthy);
  await lab.shutdown();
  const down=await inspect(null,c);
  assert.ok(down.alerts.includes('database_unavailable') && down.alerts.includes('process_down'));
  const proof={commit:process.env.GITHUB_SHA,os:process.platform,T151:true,initial,stopped:report,
    boundaryMs:60000,rejectedMs:60001,expiredSample:true,expiredBackup:true,archiveChecked:true,
    down:down.alerts,rotationFailure:true,cliRotation:true,monitorRole:true};
  writeFileSync(join(process.env.RUNNER_TEMP,'diagnostics.json'),JSON.stringify(proof));
  console.log(JSON.stringify(proof));
},{stablePorts:true});
