// Trusted Windows Server 2022 x64 platform driver. No shell interpolation,
// passwords on command lines, PATH search or changes to local user accounts.
import {spawnSync} from 'node:child_process';
import {lstatSync,readFileSync,renameSync,writeFileSync} from 'node:fs';
import {win32 as path} from 'node:path';
import {fileURLToPath} from 'node:url';

const root = String.raw`C:\Program Files\PSina`;
const server = path.join(root,'payload','bin','psina-server.exe');
const ctl = path.join(root,'payload','postgres','bin','pg_ctl.exe');
const cluster = path.join(root,'db','data');
const staging = path.join(root,'db','new');
const ps = fileURLToPath(new URL('./windows.ps1',import.meta.url));
const app = 'PSina', db = 'PSinaDB';
const init = '"' + server + '" windows-initdb "' + root + '"';
const commands = {
  PSina:'"' + server + '" windows-service "' + path.join(root,'app','server.json') + '"',
  PSinaDB:'"' + ctl + '" runservice -N "PSinaDB" -D "' + cluster + '" -w -t 90'
};

function check(ok,code) {
  if (!ok) throw new Error(code);
}

function shell(mode,...options) {
  const cmd = spawnSync(String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
    ['-NoLogo','-NoProfile','-NonInteractive','-File',ps,'-Mode',mode,...options],
    {windowsHide:true,encoding:'utf8',timeout:145000,
      // Do not load PowerShell Core modules from a calling pwsh session.
      env:{SystemRoot:'C:\\Windows',WINDIR:'C:\\Windows',SystemDrive:'C:',Path:'C:\\Windows\\System32',
        TEMP:process.env.TEMP,TMP:process.env.TMP,USERPROFILE:process.env.USERPROFILE,
        PSModulePath:'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules'}});
  const message = (cmd.stderr || '').trim();
  if (cmd.status !== 0 && /^[a-z0-9_]{3,112}$/.test(message)) throw new Error(message);
  check(cmd.status === 0,'windows_platform_failed');
  try { return JSON.parse(cmd.stdout); }
  catch { throw new Error('windows_response_invalid'); }
}

function sc(verb,name,...args) {
  const result = spawnSync(String.raw`C:\Windows\System32\sc.exe`,[verb,name,...args],
    {windowsHide:true,stdio:'ignore',timeout:45000});
  check(result.status === 0,'service_' + verb + '_failed');
}

function inspect(c,proof = false) {
  const key = c.keyPath;
  check(!key || (typeof key === 'string' && /^[a-z]:\\/i.test(key)),'secret_permissions');
  const services = shell(proof ? 'proof' : 'inspect',...(key ? ['-KeyPath',key] : []));
  for (const name of [app,db]) {
    const current = services[name];
    if (!current) continue;
    const initializer = name === db && current.image === init;
    check(c.owned === true && typeof current.account === 'string' &&
      current.account.toLowerCase() === 'nt service\\' + name.toLowerCase() &&
      (current.image === commands[name] || (initializer && current.mode === 'Manual')) &&
      current.dependency === (name === app ? db : ''),'service_conflict');
    check(current.state === 'running' || current.state === 'stopped','service_transition');
    if (current.state === 'running' || proof) check(current.minimal,'service_privileges');
  }
  return services;
}

function status(services) {
  return {
    app:services[app]?.state || 'absent',
    db:services[db]?.state || 'absent',
    automatic:services[app]?.mode === 'Auto' && services[db]?.mode === 'Auto'
  };
}

function register(services,name,image = commands[name]) {
  const existing = services[name];
  const automatic = image !== init;
  if (existing?.state === 'running') {
    check(existing.image === image && automatic && existing.mode === 'Auto','service_conflict');
    return;
  }
  // Create as demand-start first. A crash before privilege reduction cannot
  // leave a service configured to start at boot with the default token.
  if (!existing) {
    sc('create',name,'type=','own','start=','demand','obj=','NT SERVICE\\' + name,
      'binPath=',image,...(name === app ? ['depend=',db] : []));
  }
  sc('privs',name,'SeChangeNotifyPrivilege');
  if (automatic) sc('config',name,'binPath=',image,'start=','auto');
}

function directory(target) {
  const info = lstatSync(target,{throwIfNoEntry:false});
  if (!info) return false;
  check(info.isDirectory() && !info.isSymbolicLink(),'cluster_path_invalid');
  return true;
}

function version(dir) {
  const file = path.join(dir,'PG_VERSION');
  const entry = lstatSync(file,{throwIfNoEntry:false});
  check(entry?.isFile() && entry.nlink === 1 && entry.size < 16 &&
    readFileSync(file,'ascii').trim() === '18','cluster_version_invalid');
}

function initialize(c,services) {
  check(!directory(staging),'incomplete_initdb');
  if (directory(cluster)) {
    version(cluster);
    return;
  }
  check(Number.isInteger(c.dbPort) && c.dbPort >= 1024 && c.dbPort <= 65535,'invalid_port');
  check(!services[app] && (!services[db] || services[db].image === init),'cluster_missing');
  register(services,db,init);
  shell('init-acl');
  sc('start',db);
  shell('initialized');
  check(directory(staging),'initdb_failed');
  version(staging);
  const conf = path.join(staging,'postgresql.auto.conf');
  const metadata = lstatSync(conf);
  check(metadata.isFile() && metadata.nlink === 1,'cluster_path_invalid');
  writeFileSync(conf,"listen_addresses = '127.0.0.1'\nunix_socket_directories = ''\nport = " + c.dbPort + '\n',
    {flush:true});
  renameSync(staging,cluster);
}

function start(name) {
  sc('start',name);
  shell('started','-Name',name);
}

function stop(services) {
  for (const name of [app,db]) {
    if (services[name]?.state !== 'running') continue;
    sc('stop',name);
    shell('stopped','-Name',name);
  }
}

function dispatch(action,c) {
  check(process.platform === 'win32' && process.arch === 'x64' && c.root === root,'windows_target_invalid');
  if (action === 'protect') return shell('protect');
  check(action === 'inspect' || c.owned === true,'installation_unowned');
  const services = inspect(c,action === 'proof');
  const current = status(services);
  switch (action) {
    case 'inspect': return current;
    case 'init':
      initialize(c,services);
      return;
    case 'start-db':
      check(directory(cluster),'cluster_missing');
      version(cluster);
      register(services,db);
      if (current.db !== 'running') {
        shell('database-acl');
        start(db);
      }
      return;
    case 'start-app':
      check(current.db === 'running' && services[db].image === commands[db],'database_not_ready');
      register(services,app);
      shell('application-acl');
      if (current.app !== 'running') start(app);
      return;
    case 'restart': {
      check(current.automatic,'automatic_start_required');
      stop(services);
      // Start only PSina. SCM must start the database dependency first.
      start(app);
      const next = inspect(c);
      for (const name of [db,app]) {
        check(next[name]?.state === 'running' && next[name].pid !== services[name].pid,'restart_failed');
      }
      return;
    }
    case 'remove':
      stop(services);
      for (const name of [app,db]) if (services[name]) sc('delete',name);
      return shell('removed');
    case 'proof':
      check(current.automatic && current.app === 'running' && current.db === 'running','windows_proof_failed');
      return {...current,isolated:true,virtualAccounts:true,dependency:true,restrictedPrivileges:true,
        appUser:services[app].account,dbUser:services[db].account,
        appPid:services[app].pid,dbPid:services[db].pid,loopbackOnly:c.host==='127.0.0.1'};
    default: throw new Error('unknown_platform_action');
  }
}

export function platform(action,c) {
  try { return dispatch(action,c); }
  catch (error) {
    if (/^[a-z0-9_]{3,112}$/.test(error?.message ?? '')) throw error;
    throw new Error('windows_filesystem_failed');
  }
}
