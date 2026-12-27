// T197. The child sees only this delivery tree, an isolated profile and
// two real localhost services. No NODE_PATH, npm or source checkout at run time.
import assert from 'node:assert/strict';
import { spawn,spawnSync } from 'node:child_process';
import { createHash,randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { existsSync,mkdirSync,readFileSync,readdirSync,writeFileSync } from 'node:fs';
import { dirname,join } from 'node:path';
import { createInterface } from 'node:readline';
import { exchange } from '../../scripts/account-lab.mjs';
import { privatePath,save } from '../../scripts/operations/operator.mjs';
import { packageFiles } from '../../scripts/package-files.mjs';
import { withFiles as withStorage } from './database.mjs';
import { png } from './fixtures.mjs';
import { withIdentity } from './identity.mjs';

const root=join(process.env.RUNNER_TEMP,'files-dist');
const release=packageFiles(root);
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
function verify(){
  const raw=readFileSync(join(root,'inventory.json'));
  assert.equal(digest(raw),release.inventorySha256);
  const manifest=JSON.parse(raw);
  assert.equal(manifest.files.length,release.files);
  for(const entry of manifest.files){
    const data=readFileSync(join(root,entry.path));
    assert.equal(digest(data),entry.sha256);
    assert.equal(data.length,entry.bytes);
  }
  for(const name of ['playwright-core','oidc-provider','oauth2-mock-server','@embedded-postgres','pg-cloudflare']){
    assert.ok(!existsSync(join(root,'node_modules',name)));
  }
  assert.ok(readdirSync(join(root,'files','checker','node_modules')).includes('pdf-lib'));
}

function configure(ctx,storage){
  const {options,authorityConfig}=ctx;
  const folder=dirname(storage.profile.passwordFile);
  function write(name,data){
    const path=join(folder,name);
    save(path,data);
    return path;
  }
  const profile={...storage.profile,host:options.host,origin:options.origin,issuer:options.issuer,
    adapterOrigin:authorityConfig.origin,installation:ctx.installation,project:ctx.project,
    certFile:write('tls.pem',options.cert),keyFile:write('tls-key.pem',options.key),
    adapterCertFile:write('adapter.pem',authorityConfig.cert),adapterKeyFile:write('adapter-key.pem',authorityConfig.key),
    clientId:options.clientId,clientSecretFile:write('oidc',options.clientSecret),caFile:write('ca.pem',options.ca)};
  return write('files.json',JSON.stringify(profile));
}

async function run(profile,task){
  const env=Object.fromEntries(Object.entries(process.env)
    .filter(([name])=>/^(systemroot|windir|comspec|temp|tmp|tmpdir|userprofile|home)$/i.test(name)));
  if(process.platform==='win32'){
    // Load only inbox cmdlets (Get-Acl). No npm, user modules or checkout on PATH.
    const system=join(process.env.SystemRoot,'System32');
    const shell=join(system,'WindowsPowerShell','v1.0');
    env.PATH=[system,process.env.SystemRoot,shell].join(';');
    env.PSModulePath=join(shell,'Modules');
    // Keep OS, processor and logon variables for Windows PowerShell and .NET.
    // Never inherit CI credentials, NODE_PATH or package settings.
    for(const name of ['ProgramFiles','ProgramFiles(x86)','ProgramW6432','ProgramData',
      'CommonProgramFiles','CommonProgramFiles(x86)','CommonProgramW6432','ALLUSERSPROFILE',
      'APPDATA','LOCALAPPDATA','PATHEXT','SystemDrive','OS','USERNAME','USERDOMAIN',
      'USERDOMAIN_ROAMINGPROFILE','COMPUTERNAME','HOMEDRIVE','HOMEPATH','LOGONSERVER',
      'PUBLIC','SESSIONNAME','NUMBER_OF_PROCESSORS','PROCESSOR_ARCHITECTURE','PROCESSOR_IDENTIFIER',
      'PROCESSOR_LEVEL','PROCESSOR_REVISION']){
      if(process.env[name])env[name]=process.env[name];
    }
    privatePath(profile);
    const probe=spawnSync(process.execPath,['--no-global-search-paths','--input-type=module','-e',
      "import {privatePath} from './scripts/operations/operator.mjs';privatePath(process.argv[1])",profile],
      {cwd:root,env,windowsHide:true,stdio:'ignore',timeout:30000});
    if(probe.status!==0){
      const acl=spawnSync(join(shell,'powershell.exe'),['-NoProfile','-NonInteractive','-Command',`
        $ErrorActionPreference='Stop'
        try {
          $null=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
          $null=Get-Acl -LiteralPath $env:PSINA_ACL_OBJECT
        } catch {exit 42}`],
        {cwd:root,env:{...env,PSINA_ACL_OBJECT:profile},windowsHide:true,encoding:'utf8',timeout:15000});
      const codes=['Get-Acl','Module','CLR','registry','denied','initializ','environment','System.'];
      console.error(JSON.stringify({profile:true,probe:probe.status,acl:acl.status,
        categories:codes.filter(k=>acl.stderr?.includes(k))}));
    }
    assert.equal(probe.status,0);
  }
  const child=spawn(process.execPath,['--no-global-search-paths','files/start.mjs',profile,'--supervised'],
    {cwd:root,env,windowsHide:true,stdio:['pipe','pipe','pipe']});
  const close=once(child,'close');
  const kill=setTimeout(()=>child.kill('SIGKILL'),150000);
  child.stdin.on('error',()=>{});
  let diagnostics='';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data',data=>{diagnostics+=data;});
  const output=createInterface({input:child.stdout})[Symbol.asyncIterator]();
  function parse(line){
    const record=JSON.parse(line);
    assert.deepEqual(Object.keys(record).sort(),
      ['checks','event','interrupted','lastConfirmed','maxCheckMs','poolErrors','refusals','requests']);
    assert.ok(Object.entries(record).every(([k,n])=>k==='event'||(Number.isSafeInteger(n)&&n>=0)));
    assert.ok(['ready','metrics','stopped'].includes(record.event));
    return record;
  }
  let last;
  try{
    const first=await output.next();
    assert.ok(!first.done,'startup');
    assert.equal(parse(first.value).event,'ready');
    await task();
  }finally{
    child.stdin.end();
    const [code]=await close;
    clearTimeout(kill);
    if(code!==0){
      const reason=diagnostics.match(/"reason":"(files_start_failed|unsafe_acl|unsafe_path|unsafe_file|invalid_config)"/);
      console.error(JSON.stringify({exit:code,reason:reason?.[1]??'child_failed'}));
    }
    assert.equal(code,0);
  }
  for await(const line of output)last=parse(line);
  assert.equal(last?.event,'stopped');
  assert.equal(last.poolErrors,0);
  assert.ok(last.checks>0 && last.requests>0);
  assert.ok(!/-----BEGIN |[?&](code|state)=|__Host-|Bearer |client_secret|password|token/i.test(diagnostics));
  return last;
}

verify();
const checks=await withIdentity(ctx=>withStorage(async storage=>{
  const profile=configure(ctx,storage);
  const {origin,ca}=ctx.options;
  const get=(path,headers)=>exchange(origin+path,ca,'GET',headers);
  async function signIn(){
    const ready=await get('/readyz');
    assert.equal(ready.status,200);
    assert.equal(JSON.parse(ready.raw).ready,true);
    const begin=await get('/login');
    assert.equal(begin.status,303);
    const auth=await exchange(begin.headers.location,ca,'GET',{Cookie:ctx.people.anna.client.cookie});
    assert.ok([302,303].includes(auth.status));
    const callback=await exchange(auth.headers.location,ca,'GET',{Cookie:begin.headers['set-cookie'][0].split(';')[0]});
    assert.equal(callback.status,303);
    const headers={Cookie:callback.headers['set-cookie'][0].split(';')[0],'X-PSina':'1'};
    const response=await get('/session',headers);
    assert.equal(response.status,200);
    const session=JSON.parse(response.raw);
    assert.ok(session.person.id===ctx.people.anna.id);
    return {...headers,'X-CSRF':session.csrf};
  }
  let version,old;
  const first=await run(profile,async()=>{
    old=await signIn();
    const upload=await exchange(origin+'/files',ca,'POST',{...old,Origin:origin,'Content-Type':'image/png',
      'Content-Length':png.length,'X-Filename':randomUUID()+'.png','Idempotency-Key':randomUUID()},png);
    assert.equal(upload.status,201);
    const item=JSON.parse(upload.raw);
    assert.equal(item.state,'ready');
    version=item.id;
  });
  const second=await run(profile,async()=>{
    assert.equal((await get('/session',old)).status,401);
    const info=await get('/files/'+version,await signIn());
    assert.equal(info.status,200);
    const item=JSON.parse(info.raw);
    assert.ok(item.id===version && item.state==='ready' && item.size===png.length);
  });
  return [first.checks,second.checks];
}));
verify();
const result={test:'T197-install',os:process.platform,node:process.version,commit:process.env.GITHUB_SHA,
  ...release,isolatedLaunch:true,oidc:true,mtls:true,checker:true,restart:true,checks};
const directory=join(process.env.RUNNER_TEMP,'a19');
mkdirSync(directory,{recursive:true});
writeFileSync(join(directory,'install.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(result));
