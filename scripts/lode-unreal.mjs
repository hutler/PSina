// T106. Run the packaged plugin in a disposable, unattended editor. Only the
// stock CLI reads credentials. The fixture contains paths and public origins.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {cpSync,existsSync,mkdtempSync,readFileSync,readdirSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {profile} from './lode-cli.mjs';
import {bin} from './lode-server.mjs';

const readJson=file=>JSON.parse(readFileSync(file,'utf8').replace(/^\uFEFF/,''));
const testName='Lode.Identity.ProfileSwitch';

async function runEditor(editor,project,host,fixture,secrets) {
  const report=join(host,'Report');
  const env=Object.fromEntries(Object.entries(process.env)
    .filter(([k])=>/^(path|home|userprofile|systemroot|windir|comspec|temp|tmp|pathext|programfiles(?:\(x86\))?|programdata|localappdata|appdata|username|computername|systemdrive|public|number_of_processors|processor_architecture)$/i.test(k)));
  env.LODE_CONFIG_DIR=mkdtempSync(join(host,'empty-'));
  env.LODE_UNREAL_PROFILES=fixture;
  const child=spawn(editor,[project,'-ExecCmds=Automation RunTests '+testName,
    '-TestExit=Automation Test Queue Empty','-unattended','-nullrhi','-nosplash','-nosound',
    '-nopause','-stdout','-FullStdOutLogOutput','-ReportExportPath='+report,'-log',
    '-DDC=InstalledNoZenLocalFallback','-LocalDataCachePath='+join(host,'DDC')],
    {env,cwd:host,windowsHide:true,stdio:['ignore','pipe','pipe'],timeout:180000});
  // Keep the editor output private even if automation fails.
  let output='',errors='';
  child.stdout.setEncoding('utf8').on('data',s=>{output+=s;});
  child.stderr.setEncoding('utf8').on('data',s=>{errors+=s;});
  const [exit]=await once(child,'close');
  function scan(text) {
    assert.ok(!secrets.some(s=>text.includes(s)) && !/lode_[A-Za-z0-9_-]{43}/.test(text),
      'A credential appeared in Unreal output');
  }
  scan(output);
  scan(errors);
  for(const directory of [join(host,'Saved','Logs'),report]) {
    if(!existsSync(directory)) continue;
    for(const file of readdirSync(directory,{recursive:true,withFileTypes:true})) {
      if(file.isFile() && /\.(log|txt|json|xml|html)$/i.test(file.name)) {
        const bytes=readFileSync(join(file.parentPath,file.name));
        scan(bytes.toString('utf8'));
        scan(bytes.toString('utf16le'));
      }
    }
  }
  assert.equal(exit,0,'UnrealEditor-Cmd must finish unattended automation');
  assert.ok(output.includes('Lode identity sequence completed:'),'Identity test must execute, never skip');
  const result=readJson(join(report,'index.json'));
  assert.ok(result.tests.length===1 && result.tests[0].fullTestPath===testName &&
    result.tests[0].state==='Success' && !result.failed && !result.notRun && !result.inProcess,
    'Unreal profile switch failed');
}

export async function testUnreal(servers,db) {
  const engine=resolve(process.env.UE_ROOT || '../UEBASE/UE_5.8','Engine');
  const plugin=resolve(process.env.LODE_UNREAL_PLUGIN ||
    '../LODEAUDIT-worktrees/unreal-T12/unreal/Build/LodeSourceControl-UE5.8');
  const version=readJson(join(engine,'Build','Build.version'));
  assert.ok(version.MajorVersion===5 && version.MinorVersion===8,'Unreal 5.8 required');
  assert.ok(existsSync(join(plugin,'Binaries','Win64','UnrealEditor-LodeSourceControl.dll')),
    'Build the Win64 plugin and set LODE_UNREAL_PLUGIN to its package directory');
  const host=mkdtempSync(join(db.root,'ue-'));
  const project=join(host,'LodeTestHost.uproject');
  cpSync(plugin,join(host,'Plugins','LodeSourceControl'),{recursive:true});
  writeFileSync(project,JSON.stringify({FileVersion:3,Plugins:[{Name:'LodeSourceControl',Enabled:true}]}));
  const [a,b]=servers;
  const first=profile(a,db),second=profile(b,db),revoked=profile(a,db);
  const cli=await first.command(['--version']);
  const x=await first.login(),y=await second.login(),z=await revoked.login();
  assert.ok(new Set([x.token,y.token,z.token]).size===3);
  await a.adapter.logout(z.token,(await a.adapter.whoami(z.token)).token_id);
  assert.ok(existsSync(z.file) && (await a.who(z.token)).status===401);
  const fixture=join(host,'profiles.json');
  writeFileSync(fixture,JSON.stringify({lode:bin('lode'),first:first.home,second:second.home,
    revoked:revoked.home,serverA:a.origin,serverB:b.origin}),{flag:'wx'});
  await runEditor(join(engine,'Binaries','Win64','UnrealEditor-Cmd.exe'),project,host,fixture,
    [x.token,y.token,z.token]);
  await first.who();
  await second.who();
  await first.logout(x);
  await second.logout(y);
  await revoked.command(['logout']);
  assert.ok(!existsSync(z.file));
  console.log(JSON.stringify({T106:'unreal',editor:[version.MajorVersion,version.MinorVersion,
    version.PatchVersion].join('.'),cli:cli.build||cli.version,test:testName,profiles:3,
    servers:2,switch:true,authExit:3,staleIdentityCleared:true,reconnect:true,logsClean:true}));
}
