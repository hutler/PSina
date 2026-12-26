// Ubuntu 24.04 x64. No shell, inherited service environment, external
// packages or downloaded tools. The installer has already verified the payload.
import {spawnSync} from 'node:child_process';
import {
  closeSync, constants, fchmodSync, fchownSync, fstatSync, ftruncateSync, fsyncSync, lstatSync,
  openSync, readFileSync, readdirSync, readlinkSync, renameSync, unlinkSync, writeFileSync
} from 'node:fs';
import {isIPv4} from 'node:net';
import {posix as path} from 'node:path';

const root = '/srv/psina';
const postgres = root + '/payload/postgres';
const server = root + '/payload/bin/psina-server';
const cluster = root + '/db/data';
const staging = root + '/db/new';
const units = '/etc/systemd/system';
const shared = 'psina-runtime';
const names = {db:'psina-db', app:'psina-app'};
const env = {PATH:'/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL:'C', HOME:'/'};
const files = {db:'psina-db.service', app:'psina-app.service'};
const unitFile = key => path.join(units,files[key]);
const bootLink = key => path.join(units,'multi-user.target.wants',files[key]);
const stat = file => lstatSync(file,{throwIfNoEntry:false});

class InstallError extends Error {}
function requireState(ok,code) {
  if (!ok) throw new InstallError(code);
}

// Keep stderr, process arguments and password material out of diagnostics.
function run(tool,args,code,accepted=[0]) {
  const result = spawnSync(tool,args,{cwd:'/',env,stdio:['ignore','pipe','pipe'],
    encoding:'utf8',timeout:180000,maxBuffer:1024*1024});
  requireState(!result.error && accepted.includes(result.status),code);
  return result;
}
function control(...args) {
  run('/usr/bin/systemctl',['--no-pager','--no-ask-password',...args],'systemd_failed');
}
function entry(table,name) {
  const r = run('/usr/bin/getent',[table,name],'account_lookup_failed',[0,2]);
  if (r.status===2) return null;
  const line = r.stdout.trimEnd();
  requireState(!line.includes('\n') && line.startsWith(name+':'),'account_conflict');
  return line.split(':');
}
function systemId(value) {
  return /^[1-9][0-9]{0,2}$/.test(value);
}
function account(key,create) {
  const name = names[key];
  const marker = 'PSina '+key+' '+root;
  let passwd = entry('passwd',name);
  if (!passwd && create) {
    requireState(!entry('group',name),'account_conflict');
    run('/usr/sbin/useradd',['--system','--user-group','--groups',shared,'--no-create-home',
      '--home-dir','/nonexistent','--shell','/usr/sbin/nologin','--comment',marker,name],
      'create_account_failed');
    passwd = entry('passwd',name);
  }
  if (!passwd) {
    requireState(!create && !entry('group',name),'account_conflict');
    return null;
  }
  const group = entry('group',name);
  const shadow = entry('shadow',name);
  requireState(systemId(passwd[2]) && systemId(passwd[3]) && passwd[4]===marker &&
    passwd[5]==='/nonexistent' && passwd[6]==='/usr/sbin/nologin' &&
    group?.[2]===passwd[3] && !group[3] && /^[!*]/.test(shadow?.[1] ?? ''),'account_conflict');
  return {uid:Number(passwd[2]),gid:Number(passwd[3])};
}
function accounts(owned,create=false) {
  let group = entry('group',shared);
  if (!owned) {
    requireState(!group && Object.values(names).every(n=>!entry('passwd',n) && !entry('group',n)),
      'account_conflict');
    return {};
  }
  if (!group && create) {
    run('/usr/sbin/groupadd',['--system',shared],'create_group_failed');
  }
  const db = account('db',create), app = account('app',create);
  if (create) group = entry('group',shared);
  if (!group) {
    requireState(!db && !app && !create,'account_conflict');
    return {};
  }
  const expected = Object.keys(names).filter(k=>k==='db' ? db : app).map(k=>names[k]).sort();
  requireState(systemId(group[2]) && group[3].split(',').filter(Boolean).sort().join(',')===expected.join(','),
    'account_conflict');
  const gid = Number(group[2]);
  for (const [name,user] of [[names.db,db],[names.app,app]]) {
    if (!user) continue;
    const groups = run('/usr/bin/id',['-G',name],'account_lookup_failed').stdout.trim().split(/\s+/).map(Number);
    requireState(groups.length===2 && groups.includes(user.gid) && groups.includes(gid),'account_conflict');
  }
  requireState(!app || !db || (db.uid!==app.uid && db.gid!==app.gid),'account_conflict');
  return {db,app,gid};
}

function directory(file,uid=0) {
  const meta = stat(file);
  requireState(meta?.isDirectory() && meta.uid===uid && !(meta.mode & 0o022),'unsafe_directory');
  return meta;
}
// Only accept ordinary root-created objects or this installation's own files.
// Operate on a descriptor so a final-component symlink cannot redirect a chmod.
function secure(file,user,mode,directory=false) {
  const fd = openSync(file,constants.O_RDONLY|constants.O_NONBLOCK|constants.O_NOFOLLOW|
    (directory ? constants.O_DIRECTORY : 0));
  try {
    const meta = fstatSync(fd);
    requireState((directory ? meta.isDirectory() : meta.isFile() && meta.nlink===1)
      && (meta.uid===0 || meta.uid===user.uid) && !(meta.mode & 0o022),'unsafe_permissions');
    if (meta.uid!==user.uid || meta.gid!==user.gid) fchownSync(fd,user.uid,user.gid);
    if ((meta.mode & 0o7777)!==mode) fchmodSync(fd,mode);
  } finally { closeSync(fd); }
}
function appFiles(app,dir=root+'/app',checkOnly=false) {
  const top = dir===root+'/app';
  const user = top ? {uid:0,gid:app.gid} : app;
  if (!checkOnly) secure(dir,user,top?0o710:0o700,true);
  const meta = directory(dir,user.uid);
  requireState((meta.mode & 0o7777)===(top?0o710:0o700) && meta.gid===user.gid,'app_directory_permissions');
  for (const name of readdirSync(dir)) {
    const file = path.join(dir,name);
    if (stat(file)?.isDirectory()) appFiles(app,file,checkOnly);
    else {
      if (!checkOnly) secure(file,app,0o600);
      const item = stat(file);
      requireState(item?.isFile() && item.nlink===1 && item.uid===app.uid && item.gid===app.gid
        && (item.mode & 0o7777)===0o600,'app_secret_permissions');
    }
  }
}
function payload(dir=root+'/payload') {
  // A root installer may have a restrictive umask (e.g. 0077) while copying
  // the bundle. Restore traversal only within the runtime group's closed root.
  if ((directory(dir).mode & 0o7777)!==0o755) secure(dir,{uid:0,gid:0},0o755,true);
  for (const name of readdirSync(dir)) {
    const file = path.join(dir,name);
    const item = stat(file);
    if (item?.isDirectory()) payload(file);
    else {
      requireState(item?.isFile() && item.nlink===1,'unsafe_payload');
      requireState(item.uid===0,'unsafe_payload_owner');
      requireState(!(item.mode & 0o7022),'unsafe_payload_mode');
    }
  }
}

function asUser(user,args,accepted=[0]) {
  return run('/usr/bin/setpriv',['--reuid='+user.uid,'--regid='+user.gid,
    user.uid===65534 ? '--clear-groups' : '--init-groups','--no-new-privs','--',...args],
    'service_account_failed',accepted);
}
function config(c) {
  return "listen_addresses = '127.0.0.1'\nunix_socket_directories = ''\nport = "+c.dbPort+'\n';
}
function verifyCluster(c,db) {
  const meta = directory(cluster,db.uid);
  requireState((meta.mode & 0o7777)===0o700,'unsafe_cluster');
  const version = cluster+'/PG_VERSION', conf = cluster+'/postgresql.auto.conf';
  for (const file of [version,conf]) {
    const item=stat(file);
    requireState(item?.isFile() && item.nlink===1 && item.uid===db.uid && !(item.mode & 0o077),'unsafe_cluster');
  }
  requireState(readFileSync(version,'utf8').trim()==='18','cluster_version');
  requireState(readFileSync(conf,'utf8')===config(c),'cluster_configuration');
}
function initialize(c) {
  requireState(!stat(staging),'incomplete_initdb');
  payload();
  const {db,app,gid} = accounts(true,true);
  secure(root+'/admin',{uid:0,gid:0},0o700,true);
  appFiles(app);
  secure(root+'/db',db,0o700,true);
  const password = root+'/db/initpw';
  secure(password,db,0o600);
  secure(root,{uid:0,gid},0o710,true);
  if (!stat(cluster)) {
    asUser(db,['/usr/bin/env','LD_LIBRARY_PATH='+postgres+'/lib',postgres+'/bin/initdb',
      '-U','psina_local','-D',staging,'--auth=scram-sha-256','--pwfile='+password,
      '--no-locale','--encoding=UTF8']);
    directory(staging,db.uid);
    const conf=staging+'/postgresql.auto.conf';
    const fd = openSync(conf,constants.O_WRONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try {
      const item=fstatSync(fd);
      requireState(item.isFile() && item.uid===db.uid && item.nlink===1,'unsafe_cluster');
      writeFileSync(fd,config(c),{encoding:'utf8'});
      ftruncateSync(fd,Buffer.byteLength(config(c)));
      fsyncSync(fd);
    } finally { closeSync(fd); }
    requireState(!stat(cluster),'unexpected_cluster');
    renameSync(staging,cluster);
  }
  verifyCluster(c,db);
}

function unit(key,c) {
  const db = key==='db';
  const lines = [
    '[Unit]',
    'Description=PSina '+(db?'PostgreSQL database':'account server'),
    ...(db ? [] : ['Requires='+files.db,'After='+files.db+' network.target','PartOf='+files.db]),
    '',
    '[Service]',
    'User='+names[key], 'Group='+names[key], 'SupplementaryGroups='+shared,
    'WorkingDirectory='+root, 'UMask=0077', 'Environment=LC_ALL=C',
    'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'LimitCORE=0',
    'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes', 'PrivateDevices=yes',
    'ProtectKernelModules=yes', 'ProtectKernelTunables=yes', 'ProtectControlGroups=yes',
    'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
    'InaccessiblePaths='+root+'/admin '+root+(db?'/app':'/db'),
    ...(db || c.host==='127.0.0.1' ? ['IPAddressDeny=any','IPAddressAllow=localhost'] : []),
    'Restart=on-failure', 'RestartSec=3s',
    // No dependency on libsystemd in the bundled PostgreSQL. pg_ctl waits
    // for recovery and readiness before the dependent service is released.
    ...(db ? [
      'Type=forking',
      'ReadWritePaths='+cluster,
      'Environment=LD_LIBRARY_PATH='+postgres+'/lib',
      'PIDFile='+cluster+'/postmaster.pid',
      'ExecStart='+postgres+'/bin/pg_ctl start -D '+cluster+' -s -w -t 120',
      'ExecStop='+postgres+'/bin/pg_ctl stop -D '+cluster+' -m fast -s -w -t 120',
      'TimeoutStartSec=150s','TimeoutStopSec=150s','KillMode=mixed','KillSignal=SIGINT'
    ] : [
      'Type=exec',
      'ExecStart='+server+' serve '+root+'/app/server.json',
      'TimeoutStopSec=30s'
    ]),
    '',
    '[Install]',
    'WantedBy=multi-user.target',
    ''
  ];
  return lines.join('\n');
}

function checkUnitFile(key,c) {
  const file = unitFile(key), info=stat(file);
  if (!info) return false;
  requireState(c.owned && info.isFile() && info.uid===0 && info.nlink===1 &&
    !(info.mode & 0o022) && readFileSync(file,'utf8')===unit(key,c),'service_conflict');
  return true;
}
function state(key,c) {
  const installed = checkUnitFile(key,c);
  const link=bootLink(key);
  const enabled=stat(link);
  if (enabled) requireState(installed && enabled.isSymbolicLink() && enabled.uid===0
    && path.resolve(path.dirname(link),readlinkSync(link))===unitFile(key),'service_conflict');
  const properties = ['LoadState','ActiveState','UnitFileState','FragmentPath','DropInPaths',
    'MainPID','User','Group','NeedDaemonReload'];
  const command = run('/usr/bin/systemctl',['--no-pager','--no-ask-password','show','--all',
    '--property='+properties.join(','),files[key]],'systemd_query_failed',[0,4]);
  const values = Object.fromEntries(command.stdout.trimEnd().split('\n').map(line=>{
    const i=line.indexOf('=');
    return [line.slice(0,i),line.slice(i+1)];
  }));
  requireState(!values.DropInPaths,'service_conflict');
  // A crash between publishing a unit and daemon-reload can leave the unit
  // file on disk without a loaded fragment. The next start reloads it.
  if (values.LoadState==='not-found' && !values.FragmentPath && values.ActiveState==='inactive') {
    return {status:installed?'stopped':'absent',automatic:false};
  }
  requireState(installed && values.LoadState==='loaded' && values.FragmentPath===unitFile(key)
    && values.User===names[key] && values.Group===names[key],'service_conflict');
  requireState(['active','inactive','failed'].includes(values.ActiveState),'service_transition');
  return {status:values.ActiveState==='active'?'running':'stopped',
    automatic:!!enabled && values.UnitFileState==='enabled',pid:Number(values.MainPID),
    reload:values.NeedDaemonReload==='yes'};
}
function inspect(c) {
  directory('/srv');
  directory(units);
  if (stat(root)) directory(root);
  else requireState(!c.owned,'installation_missing');
  const users=accounts(c.owned);
  if (c.owned && ['cluster','database','configured','ready','removed'].includes(c.phase)) {
    const meta=directory(root);
    requireState(users.app && users.db && meta.gid===users.gid && (meta.mode & 0o7777)===0o710,
      'installation_permissions');
    requireState((directory(root+'/admin').mode & 0o7777)===0o700 &&
      (directory(root+'/db',users.db.uid).mode & 0o7777)===0o700,'installation_permissions');
    verifyCluster(c,users.db);
    if (c.phase==='ready' || c.phase==='removed') appFiles(users.app,root+'/app',true);
  }
  const db=state('db',c),app=state('app',c);
  requireState((db.status==='absent' || users.db) && (app.status==='absent' || users.app),'account_conflict');
  return {app:app.status,db:db.status,automatic:app.automatic && db.automatic};
}
function register(key,c) {
  if (!checkUnitFile(key,c)) {
    const file=unitFile(key);
    writeFileSync(file,unit(key,c),{flag:'wx',mode:0o644,flush:true});
  }
  control('daemon-reload');
  const before=state(key,c);
  if (!before.automatic) control('enable',files[key]);
  control('start',files[key]);
  const after=state(key,c);
  requireState(after.status==='running' && after.automatic,'service_start_failed');
}
function remove(c) {
  for (const key of ['app','db']) {
    if (!checkUnitFile(key,c)) continue;
    control('stop',files[key]);
    control('disable',files[key]);
    requireState(checkUnitFile(key,c) && !stat(bootLink(key)),'service_conflict');
    unlinkSync(unitFile(key));
  }
  control('daemon-reload');
  requireState(state('app',c).status==='absent' && state('db',c).status==='absent','service_remove_failed');
}
function proof(c,users) {
  const {db,app}=users;
  verifyCluster(c,db);
  appFiles(app,root+'/app',true);
  const pids={};
  for (const key of ['db','app']) {
    const {pid,status,automatic,reload}=state(key,c);
    requireState(status==='running' && pid>1 && automatic && !reload,'service_not_automatic');
    const proc='/proc/'+pid;
    const record = readFileSync(proc+'/status','utf8');
    const ids = record.match(/^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$/m);
    requireState(ids && ids.slice(1).every(uid=>Number(uid)===users[key].uid)
      && readlinkSync(proc+'/exe')===(key==='db'?postgres+'/bin/postgres':server),'service_identity_failed');
    pids[key]=pid;
  }
  const access = (user,flag,file,allowed) => {
    const {status}=asUser(user,['/usr/bin/test',flag,file],[0,1]);
    requireState((status===0)===allowed,'service_isolation_failed');
  };
  for (const user of [db,app,{uid:65534,gid:65534}]) {
    access(user,'-x',root+'/admin',false);
    for (const file of ['admin/local.json','admin/db.json','admin/migrator']) {
      access(user,'-r',root+'/'+file,false);
    }
    for (const file of ['server.json','runtime','factors','key.pem']) {
      access(user,'-r',root+'/app/'+file,user===app);
    }
    access(user,'-r',root+'/db/initpw',user===db);
    access(user,'-r',cluster+'/PG_VERSION',user===db);
    access(user,'-w',server,false);
    access(user,'-w',root,false);
  }
  return {isolated:true,automatic:true,appUser:names.app,dbUser:names.db,
    appPid:pids.app,dbPid:pids.db,loopbackOnly:c.host==='127.0.0.1'};
}

export function platform(action,c) {
  try {
    requireState(process.platform==='linux' && process.arch==='x64','unsupported_platform');
    requireState(process.getuid()===0,'root_required');
    requireState(c.root===root && isIPv4(c.host) && Number.isInteger(c.dbPort)
      && c.dbPort>=1024 && c.dbPort<=65535 && Number.isInteger(c.port)
      && c.port>=1024 && c.port<=65535 && c.dbPort!==c.port,'invalid_linux_configuration');
    if (action==='inspect') return inspect(c);
    directory('/srv');
    directory(root);
    if (action==='protect') return secure(root,{uid:0,gid:0},0o700,true);
    requireState(c.owned,'installation_unowned');
    const current=inspect(c);
    if (action==='init') return initialize(c);
    if (action==='remove') return remove(c);
    const users=accounts(true);
    requireState(users.app && users.db,'missing_service_accounts');
    if (action==='proof') return proof(c,users);
    verifyCluster(c,users.db);
    if (action==='start-db') return register('db',c);
    if (action==='start-app') {
      requireState(current.db==='running','database_not_running');
      appFiles(users.app);
      return register('app',c);
    }
    if (action==='restart') {
      requireState(current.automatic,'service_not_automatic');
      control('stop',files.app,files.db);
      control('daemon-reload');
      // Deliberately request only the app. Requires= must pull in PostgreSQL.
      control('start',files.app);
      const after=inspect(c);
      requireState(after.db==='running' && after.app==='running','service_start_failed');
      return;
    }
    throw new InstallError('unknown_platform_action');
  } catch (error) {
    if (error instanceof InstallError) throw error;
    throw new InstallError('linux_filesystem_failed');
  }
}
