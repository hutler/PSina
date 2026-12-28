import {spawn} from 'node:child_process';
import {randomBytes,createHmac} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {homedir} from 'node:os';
import {setTimeout as delay} from 'node:timers/promises';
import {profile} from '../../messenger/profile.mjs';
import {guest} from './guest.mjs';

export const random=()=>randomBytes(32).toString('hex');
export async function call(base,path,token,body,method=body?'POST':'GET'){
  const res=await fetch(base+path,{method,signal:AbortSignal.timeout(6000),redirect:'error',
    headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},
    body:body?JSON.stringify(body):undefined});
  return {status:res.status,data:await res.json()};
}
export async function api(...args){
  const {status,data}=await call(...args);
  if(![200,201].includes(status))throw Error('matrix_'+status);
  return data;
}
export async function password(base,user,password,device_id){
  return api(base,'/_matrix/client/v3/login',null,{
    type:'m.login.password',identifier:{type:'m.id.user',user},password,device_id
  });
}
async function owner(base,secret){
  const path='/_synapse/admin/v1/register';
  const {nonce}=await api(base,path);
  const username='operator',pass=random();
  const mac=createHmac('sha1',secret).update([nonce,username,pass,'admin'].join('\0')).digest('hex');
  await api(base,path,null,{nonce,username,password:pass,admin:true,mac,inhibit_login:true});
  const emergency=()=>password(base,username,pass);
  const {access_token:admin}=await emergency();
  return {admin,emergency};
}
export async function withSynapse(ctx,element,test,{recovery=false}={}){
  const {lab,pair,origin}=ctx;
  const portServer=createServer();
  portServer.listen(0,'127.0.0.1');
  await once(portServer,'listening');
  const port=portServer.address().port;
  await new Promise(ok=>portServer.close(ok));
  const base='http://127.0.0.1:'+port,shared=random();
  const config={
    ...profile({issuer:lab.base,clientId:pair.client_id,secretPath:'client.secret',element}),
    server_name:'chat.test',public_baseurl:origin+'/',report_stats:false,
    pid_file:'server.pid',signing_key_path:'signing.key',media_store_path:'media',
    registration_shared_secret:shared,macaroon_secret_key:random(),form_secret:random(),
    trusted_key_servers:[],suppress_key_server_warning:true,federation_domain_whitelist:[],
    listeners:[{port,bind_addresses:['127.0.0.1'],tls:false,type:'http',x_forwarded:true,
      resources:[{names:['client'],compress:false}]}],
    database:{name:'sqlite3',args:{database:'lab.db'}},
    rc_login:{address:{per_second:10,burst_count:50},account:{per_second:5,burst_count:15}},
    ca:lab.ca.toString(),secret:pair.client_secret
  };
  if(recovery)config.psina_chat_recovery=true;
  const script=readFileSync(new URL('./server.py',import.meta.url)).toString('base64');
  const python=['-c',"import base64;exec(base64.b64decode('"+script+"'))"];
  const vm=process.platform==='win32';
  let command;
  function attach(output,input){
    const messages=createInterface({input,crlfDelay:Infinity});
    messages.on('error',()=>messages.close());
    command=async line=>{
      const reply=once(messages,'line',{signal:AbortSignal.timeout(60000)});
      output.write(line+'\n');
      return (await reply)[0];
    };
  }
  const child=vm?await guest(config,port,recovery?attach:undefined):
    spawn(homedir()+'/psina-synapse/bin/python',python,
      recovery?{stdio:['pipe','pipe','pipe','pipe']}:undefined);
  if(!vm && recovery)attach(child.stdin,child.stdio[3]);
  let log='';
  for(const stream of [child.stderr,child.stdout])stream.on('data',data=>{log=(log+data.toString()).slice(-80000);});
  child.stdin.on('error',()=>{});
  const done=once(child,'close');
  if(!vm)child.stdin.write(JSON.stringify(config)+'\n');
  async function ready(){
    const deadline=Date.now()+(vm?180000:60000);
    let up=false;
    while(Date.now()<deadline){
      if(child.exitCode!==null)break;
      try{
        const res=await call(base,'/_matrix/client/versions');
        if(res.data.versions?.length){up=true;break;}
      }catch(error){
        if(!error.cause?.code?.startsWith('ECONN') &&
          !(vm && (error.cause?.code==='UND_ERR_SOCKET'||error.name==='TimeoutError')))throw error;
      }
      await delay(250);
    }
    if(!up)throw Error('synapse_start');
  }
  async function snapshot(){
    const saved=await command('snapshot');
    if(!/^snapshot [0-9a-f]{64}$/.test(saved))throw Error('synapse_snapshot');
    const restore='restore '+saved.slice(9);
    return async()=>{
      if(await command(restore)!==restore)throw Error('synapse_restore');
      await ready();
    };
  }
  try{
    await ready();
    const account=await owner(base,shared);
    const version=await api(base,'/_synapse/admin/v1/server_version',account.admin);
    if(version.server_version!=='1.167.1')throw Error('synapse_version');
    console.log('Synapse 1.167.1 ready');
    return await test({base,...account,...(recovery?{snapshot}:{})});
  }catch(error){
    // Never print Synapse log lines, exception messages or request parameters.
    const hints=['CERTIFICATE_VERIFY_FAILED','ConfigError','ConnectionRefused','InvalidClaim',
      'InvalidKey','ImportError','ModuleNotFound','PermissionError','SSLError','No such file',
      'ValueError','TypeError','not supported','PKCE','invalid_client','invalid_grant','failed to verify',
      'authlib','oidc_providers','trusted_key_servers','Error during startup','ConnectionLost','Traceback',
      'invalid_request','Unable to get','Config is missing','registration','attribute requirement',
      'Invalid JSON','Unable to find','Unauthorized','missing_token','missing_claim','invalid_claim',
      'Kernel panic','not found','cannot open','modprobe','stty','ip addr','python3.12','could not',
      'libstdc++','libgcc','libexpat','libcrypt','libz.so','Error loading','Failed to','qemu-system'];
    console.log(JSON.stringify({process:child.exitCode,diagnostics:hints.filter(h=>log.includes(h)),
      libraries:[...log.matchAll(/\b(lib[\w.+-]{1,40}\.so[.\d]*): cannot open/g)].map(m=>m[1]).slice(-5),
      modules:[...log.matchAll(/ModuleNotFoundError: No module named '([\w.]{1,40})'/g)].map(m=>m[1]).slice(-5),
      frames:[...log.matchAll(/([A-Za-z_]+\.py)", line (\d+)/g)].slice(-8).map(m=>m[1]+':'+m[2])}));
    throw error;
  }finally{
    if(vm)child.kill();
    else child.stdin.end('\n');
    const timer=setTimeout(()=>child.kill(),16000);
    await done;
    clearTimeout(timer);
  }
}
