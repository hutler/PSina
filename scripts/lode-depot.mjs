import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {mkdirSync,writeFileSync,unlinkSync} from 'node:fs';
import {bin} from './lode-server.mjs';

export const target={depot:'game',branch:'main',path:'Content/Environment/rock.txt',revision:2};
export const adjacent={...target,path:'Content/Private/rock.txt'};

export async function seed({admin,api,dir,userName,upstream}) {
  const post=async(path,body)=>{
    const {status,data}=await api(path,{token:admin,body});
    assert.ok([200,201].includes(status),path+' '+status+' '+(data.code??''));
    return data;
  };
  await post('/admin/principals',{name:'bot',kind:'agent',owner:userName});
  await post('/depots',{name:target.depot});
  for(const name of [userName,'bot']) {
    const rule={depot:target.depot,branch:target.branch,subject:{kind:'user',name},level:'read'};
    await post('/admin/acl',{...rule,path:'**',effect:'allow'});
    await post('/admin/acl',{...rule,path:'Content/Private/**',effect:'deny'});
  }
  const cwd=join(dir,'seed');
  const file=join(dir,'seed-credential');
  writeFileSync(file,admin,{mode:0o600,flag:'wx'});
  const cli=(cwd,...args)=>{
    const result=spawnSync(bin('lode'),['--json',...args],{cwd,encoding:'utf8',timeout:45000,
      windowsHide:true,env:{...process.env,LODE_CONFIG_DIR:join(dir,'seed-profile'),LODE_SERVER:upstream,
        LODE_TOKEN_FILE:file,LODE_PROXY:''}});
    assert.equal(result.status,0,'seed '+args[0]+' '+JSON.parse(result.stdout).error?.code);
    return JSON.parse(result.stdout);
  };
  try {
    cli(dir,'checkout',target.depot,cwd);
    for(const folder of ['Environment','Private']){
      mkdirSync(join(cwd,'Content',folder),{recursive:true});
      writeFileSync(join(cwd,'Content',folder,'rock.txt'),folder+'\n');
    }
    cli(cwd,'commit','-A','-m','migration fixture');
  } finally {unlinkSync(file);}
}
