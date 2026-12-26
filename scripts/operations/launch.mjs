// Launch only an explicitly selected local binary. Suppress all raw child output.
import {spawn,spawnSync} from 'node:child_process';
import {request} from 'node:https';
import {isIP} from 'node:net';
import {checkServerIdentity} from 'node:tls';
import {once} from 'node:events';
import {bytes,requireState as need} from './operator.mjs';

export function run(binary,args){
  const cmd=spawnSync(binary,args,{encoding:'utf8',timeout:120000,windowsHide:true});
  need(cmd.status===0,'operator_command_failed');
  return JSON.parse(cmd.stdout);
}
export function call(base,ca,path,body,cookie,csrf,origin=base){
  return new Promise((ok,fail)=>{
    const {hostname,host}=new URL(origin);
    const req=request(base+path,{method:body?'POST':'GET',agent:false,ca,signal:AbortSignal.timeout(30000),
      rejectUnauthorized:true,servername:isIP(hostname)?'':hostname,
      checkServerIdentity:(_,cert)=>checkServerIdentity(hostname,cert),
      headers:{'X-PSina':'1',Origin:origin,Host:host,'Content-Type':'application/json',
        ...(cookie?{Cookie:cookie,'X-CSRF':csrf}:{})}},res=>{
      let text='';
      res.on('data',s=>text+=s);
      res.on('error',fail);
      res.on('end',()=>{
        try{ok({status:res.statusCode,body:JSON.parse(text),cookie:res.headers['set-cookie']?.[0]?.split(';')[0]})}
        catch{fail(Error('invalid_https_response'))}
      });
    });
    req.on('error',fail);
    req.end(body && JSON.stringify(body));
  });
}
export async function supervised(binary,server,test){
  const cfg=JSON.parse(bytes(server)),ca=bytes(cfg.ca_file);
  const child=spawn(binary,['serve',server,'--supervised'],{windowsHide:true,stdio:['pipe','pipe','ignore']});
  child.stdin.on('error',()=>{});
  const stopped=once(child,'close').catch(()=>[1]);
  try{
    const first=await new Promise((ok,fail)=>{
      let text='';
      const timer=setTimeout(()=>fail(Error('startup_timeout')),30000);
      child.stdout.setEncoding('utf8');
      child.stdout.on('data',value=>{
        text+=value;
        if(text.includes('\n')){clearTimeout(timer);ok(text.split('\n')[0])}
      });
      stopped.then(()=>{clearTimeout(timer);fail(Error('listener_failed'))});
    });
    const {listening,adapter_listening}=JSON.parse(first);
    need(/^127\.\d+\.\d+\.\d+:\d+$/.test(listening),'not_isolated');
    const base='https://'+listening;
    // The operator probe connects only to loopback, while the registered name
    // remains authoritative for SNI, certificate verification, Host and Origin.
    const port=new URL(base).port;
    const origin='https://'+cfg.server_name+(port?':'+port:'');
    const ready=await call(base,ca,'/readyz',null,null,null,origin);
    need(ready.status===200 && ready.body.ready,'not_ready');
    return await test({base,origin,adapterBase:adapter_listening?'https://'+adapter_listening:null,ca});
  }finally{
    const timeout=setTimeout(()=>child.kill(),12000);
    child.stdin.end();
    const [code]=await stopped;
    clearTimeout(timeout);
    need(code===0,'abnormal_stop');
  }
}
export async function ownerLogin({base,origin,ca},credentials){
  const result=await call(base,ca,'/auth/login',credentials,null,null,origin);
  need(result.status===200 && result.cookie && result.body.csrf,'owner_login_failed');
  const who=await call(base,ca,'/api/v1/whoami',null,result.cookie,result.body.csrf,origin);
  need(who.status===200 && who.body.data.owner && who.body.data.login===credentials.login,'wrong_owner');
  const logout=await call(base,ca,'/auth/logout',{},result.cookie,result.body.csrf,origin);
  need(logout.status===200,'logout_failed');
  return who.body.data.id;
}
