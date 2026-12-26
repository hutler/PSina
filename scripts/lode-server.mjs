// Disposable loded. Its PostgreSQL backend has a dedicated, unprivileged database.
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {createServer} from 'node:net';
import {join,resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {bridge,listen} from '../adapters/lode/bridge.mjs';
export const bin=name=>resolve(process.env.LODE_BIN || 'target/lode/debug',
  name+(process.platform==='win32'?'.exe':''));
export async function spare() {
  const temp=createServer();
  const port=await listen(temp);
  await new Promise(resolve=>temp.close(resolve));
  return port;
}
const secret=()=>randomBytes(32).toString('hex');
export async function lodeServer(db,name) {
  const pg=name==='b';
  const installation=pg?'lode-pg':'lode-sq';
  const dir=join(db.root,installation),config=join(dir,'loded.toml');
  const env=Object.fromEntries(Object.entries(process.env)
    .filter(([k])=>/^(path|home|userprofile|systemroot|windir|comspec|temp|tmp|tmpdir|pathext)$/i.test(k)));
  if(pg) {
    const password=secret();
    await db.admin.query("CREATE ROLE lode_lab LOGIN PASSWORD '"+password+"'");
    await db.admin.query('CREATE DATABASE lode_lab OWNER lode_lab');
    env.LODE_TEST_POSTGRES='postgres://lode_lab:'+password+'@127.0.0.1:'+db.port+'/lode_lab?sslmode=disable';
  }
  const init=spawnSync(bin('loded'),['init',dir],{cwd:db.root,env,encoding:'utf8',windowsHide:true,timeout:60000});
  assert.equal(init.status,0,'loded init '+installation);
  assert.ok(existsSync(join(dir,pg?'test-postgres-url':'meta.db')));
  const admin=init.stdout.trim().split('\n').at(-1).trim();
  const port=await spare(),key=secret();
  const origin='http://127.0.0.1:'+port;
  const adapter=bridge({port,installation,secret:key});
  const file=join(dir,'adapter-secret');
  writeFileSync(file,key,{mode:0o600,flag:'wx'});
  writeFileSync(config,readFileSync(config,'utf8').replace('127.0.0.1:7480','127.0.0.1:'+port));
  env.LODE_PSINA_KEY_FILE=file;
  env.LODE_PSINA_INSTALLATION=installation;
  env.LODE_PSINA_PORT=String(await adapter.listen());
  const child=spawn(bin('loded'),['serve','--config',config],{
    cwd:dir,env,stdio:'ignore',windowsHide:true});
  async function close() {
    if(child.exitCode===null && child.signalCode===null) {
      const stopped=once(child,'exit');
      child.kill();
      await stopped;
    }
    await adapter.close();
  }
  async function api(path,{token,body,method=body?'POST':'GET'}={}) {
    const res=await fetch(origin+'/api/v1'+path,{method,signal:AbortSignal.timeout(10000),redirect:'error',
      headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},
      body:body?JSON.stringify(body):undefined});
    return {status:res.status,data:res.status===204?null:await res.json()};
  }
  try {
    let ready=false;
    for(let i=0;i<200 && child.exitCode===null;i++) {
      if(await adapter.info().catch(()=>null)){ready=true;break;}
      await delay(100);
    }
    assert.ok(ready,'loded start '+installation);
    const userName=pg?'artist-pg':'artist';
    const credentials={name:userName,password:secret()};
    const legacy={...credentials,kind:'user',sso:'before@example.test'};
    assert.equal((await api('/admin/principals',{token:admin,body:legacy})).status,201);
    async function login() {
      const result=await api('/auth/login',{body:credentials});
      assert.equal(result.status,200,'legacy sign-in');
      return result.data.token;
    }
    const original=await login();
    const local_id=await adapter.identify(original);
    const prove=async()=>adapter.identify(await login());
    return {upstream:origin,userName,adapter,api,login,original,local_id,prove,installation,admin,dir,name,close};
  } catch(e) {await close();throw e;}
}
