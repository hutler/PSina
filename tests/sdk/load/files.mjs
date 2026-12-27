import {request} from 'node:https';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {join} from 'node:path';
import {exchange,totp} from '../../../scripts/account-lab.mjs';
import {check,sha,save} from '../../../scripts/load/common.mjs';
import {largePNG} from '../../files/fixtures.mjs';

const size=1024**2;
function raw(ctx,path,headers,body){
  return new Promise((resolve,reject)=>{
    const call=request(ctx.origin+path,{ca:ctx.lab.ca,agent:false,signal:AbortSignal.timeout(15000),
      method:body?'POST':'GET',headers},async response=>{
      try{
        const chunks=[];
        let length=0;
        for await(const chunk of response){
          check((length+=chunk.length)<=size,'oversized_file');
          chunks.push(chunk);
        }
        check(response.complete,'truncated_file');
        resolve({status:response.statusCode,headers:response.headers,data:Buffer.concat(chunks)});
      }catch(e){reject(e);}
    });
    call.once('error',reject);
    call.end(body);
  });
}

async function login(ctx,person){
  const {origin,lab}=ctx;
  const start=await exchange(origin+'/login',lab.ca,'GET');
  check(start.status===303 && start.headers.location.startsWith(lab.base+'/oidc/authorize?'),'files_oidc');
  const auth=await exchange(start.headers.location,lab.ca,'GET',{Cookie:person.client.cookie});
  check([302,303].includes(auth.status) && auth.headers.location.startsWith(origin+'/callback?'),'files_authorize');
  const cb=await exchange(auth.headers.location,lab.ca,'GET',
    {Cookie:start.headers['set-cookie'][0].split(';')[0]});
  check(cb.status===303,'files_login');
  const headers={Cookie:cb.headers['set-cookie'][0].split(';')[0],'X-PSina':'1'};
  const session=await raw(ctx,'/session',headers);
  check(session.status===200,'files_session');
  const info=JSON.parse(session.data);
  check(info.person.id===person.id && info.csrf,'files_identity');
  return {...headers,'X-CSRF':info.csrf};
}

export async function prepareTransfers(ctx,out,profile){
  const {people,origin}=ctx;
  let writer=await login(ctx,people.anna);
  let reader=await login(ctx,people.ilya);
  const other=await login(ctx,people.vera);
  const png=largePNG(size),digest=sha(png);
  async function mutate(path,content,status,extra={}){
    const data=Buffer.isBuffer(content)?content:Buffer.from(JSON.stringify(content));
    const response=await raw(ctx,path,{...writer,Origin:origin,'Content-Type':'application/json',
      'Content-Length':data.length,'Idempotency-Key':randomUUID(),...extra},data);
    check(response.status===status,'files_mutation');
    return JSON.parse(response.data);
  }
  const file=await mutate('/files',png,201,{'X-Filename':randomUUID()+'.png','Content-Type':'image/png'});
  check(file.size===size && file.state==='ready','file_scan');
  const share=await mutate('/shares',{file:file.id,hours:1,recipient:people.ilya.id},201);
  const path='/shares/'+share.id;
  async function deny(who){
    const res=await raw(ctx,path+'/content',who);
    check(res.status===404 && !res.data.length && !res.headers['content-disposition'] &&
      !res.headers.etag && !res.headers['content-type'],'file_exposure');
  }
  await deny(other);
  const samples=[];
  const count=profile.warmup+profile.duration;
  const before=ctx.metrics();
  async function read(index,clock){
    const begin=performance.now(),lagMs=begin-clock-index*1000;
    let status=0,bytes=0,ok=false;
    try{
      const res=await raw(ctx,path+'/content',reader);
      status=res.status;
      bytes=res.data.length;
      ok=status===200 && bytes===size && res.headers['content-type']==='image/png' && sha(res.data)===digest;
    }catch{/* count transport failures, never log URLs or HTTP bodies */}
    samples.push({index,status,bytes,ok,lagMs,elapsedMs:performance.now()-begin});
  }
  return async function transfer(clock){
    const start=Date.now();
    const jobs=[];
    let renewals=0,renewalErrors=0;
    for(let i=0;i<count;i++){
      const due=clock+i*1000;
      while(due>performance.now())await delay(Math.max(1,due-performance.now()));
      jobs.push(read(i,clock));
      // Re-enter via the real OIDC client before the five-minute lifetime
      // expires. Do not pause the open-loop schedule, retry or backfill reads.
      if(i && i%180===0){
        jobs.push(login(ctx,people.ilya).then(headers=>{
          reader=headers;
          renewals++;
        },()=>{renewalErrors++;}));
      }
    }
    await Promise.all(jobs);
    while(clock+count*1000>performance.now())await delay(Math.max(1,clock+count*1000-performance.now()));
    const end=ctx.metrics();
    const measured=samples.filter(s=>s.index>=profile.warmup);
    const times=measured.map(s=>s.elapsedMs+Math.max(0,s.lagMs)).sort((a,b)=>a-b);
    const report={start,profile:{preparedVersions:1,versionBytes:size,transfersPerSecond:1,
      policy:ctx.store.policy},confirmedChecks:end.checks-before.checks,maxCheckMs:end.maxCheckMs,
      interrupted:end.interrupted-before.interrupted,requests:measured.length,renewals,renewalErrors,
      verifiedBytes:measured.filter(s=>s.ok).length*size,
      errors:samples.filter(s=>!s.ok).length,otherDenied:true,revokedDenied:false,
      lateStarts:samples.filter(s=>s.lagMs>=1000).length,
      p95Ms:times[Math.ceil(times.length*.95)-1]};
    save(join(out,'transfers.json'),samples.sort((a,b)=>a.index-b.index));
    try{
      if(count>=180){
        // Revocation is a privileged operation. Obtain a fresh local MFA
        // session after the window, without extending the uploader's old one.
        const {login:name,password,seed}=people.anna;
        const client=ctx.lab.client(name);
        const reauth=await client.post('login',{login:name,password,code:totp(seed)});
        check(reauth.status===200,'files_fresh_mfa');
        writer=await login(ctx,{...people.anna,client});
        report.freshMfa=true;
      }
      await mutate(path+'/revoke',{},200);
      await deny(reader);
      report.revokedDenied=true;
    }finally{save(join(out,'files.json'),report);}
    check(!renewalErrors && renewals===Math.floor((count-1)/180) &&
      !report.errors && !report.interrupted && !report.lateStarts &&
      report.confirmedChecks>=count*2 && report.verifiedBytes===size*profile.duration,'file_transfer');
    return report;
  };
}
