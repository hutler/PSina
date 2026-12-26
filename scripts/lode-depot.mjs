import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {join} from 'node:path';
import {mkdirSync,writeFileSync,unlinkSync} from 'node:fs';
import {bin} from './lode-server.mjs';

export const target={depot:'game',branch:'main',path:'Content/Environment/rock.txt',revision:2};
export const adjacent={...target,path:'Content/Private/rock.txt'};

export async function seed({admin,original,api,dir,userName,upstream}) {
  const post=async(path,body)=>{
    const {status,data}=await api(path,{token:admin,body});
    assert.ok([200,201].includes(status),path+' '+status+' '+(data.code??''));
    return data;
  };
  await post('/admin/principals',{name:'bot',kind:'agent',owner:userName});
  await post('/depots',{name:target.depot});
  for(const name of [userName,'bot']) {
    const rule={depot:target.depot,branch:target.branch,subject:{kind:'user',name},level:'read'};
    await post('/admin/acl',{...rule,path:'**',effect:'allow',level:name==='bot'?'read':'write'});
  }
  const cwd=join(dir,'seed');
  const file=join(dir,'seed-credential');
  writeFileSync(file,original,{mode:0o600,flag:'wx'});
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
    cli(cwd,'lock',target.path);
    writeFileSync(join(cwd,target.path),'legacy shelf\n');
    cli(cwd,'shelve','--keep','-m','before linking');
  } finally {unlinkSync(file);}
  for(const name of [userName,'bot']) {
    await post('/admin/acl',{depot:target.depot,branch:target.branch,subject:{kind:'user',name},
      path:'Content/Private/**',effect:'deny',level:'read'});
  }
  const password=randomBytes(32).toString('hex');
  assert.equal((await api('/admin/principals/admin',{method:'PATCH',token:admin,body:{password}})).status,200);
  const snapshot=async token=>{
    const data={};
    for (const path of ['/admin/principals','/admin/acl','/depots/game/branches',
      '/depots/game/locks','/depots/game/revisions/2','/depots/game/shelves/1']) {
      const result=await api(path,{token});
      assert.equal(result.status,200,path);
      data[path]=result.data;
    }
    assert.equal(data['/depots/game/revisions/2'].author.name,userName);
    assert.ok(JSON.stringify(data['/depots/game/locks']).includes(target.path));
    assert.ok(JSON.stringify(data['/depots/game/shelves/1']).includes('before linking'));
    return createHash('sha256').update(JSON.stringify(data)).digest('hex');
  };
  const before=await snapshot(admin);
  return async(expectedShelves=2)=>{
    const logged=await api('/auth/login',{body:{name:'admin',password}});
    assert.equal(logged.status,200);
    const token=logged.data.token;
    const after=await snapshot(token);
    assert.equal(before,after);
    const shelves=await api('/depots/game/shelves',{token});
    assert.equal(shelves.status,200);
    assert.equal(shelves.data.shelves.length,expectedShelves,'unexpected shelf count');
    return {before,after};
  };
}
