// Real HTTPS, two distinct databases, issuer, mTLS and separate browser
// cookies. Only the storage clock and the boundary after a flushed block
// are controlled. Nothing in this test permits an offline positive answer.
import assert from 'node:assert/strict';
import {request} from 'node:https';
import {createHash,randomUUID,randomBytes} from 'node:crypto';
import {mkdirSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {exchange} from '../../scripts/account-lab.mjs';
import {withFiles} from './lab.mjs';
import {jpeg,png,makePDF,largePNG} from './fixtures.mjs';
import {scan} from '../../files/scan.mjs';
import {blockSize} from '../../files/download.mjs';
import {backup,restore,reconcile} from '../../files/maintenance.mjs';

const hash=b=>createHash('sha256').update(b).digest('hex');
let clock=Date.now(),intercept=null,quarantine=true;
const blocks=[],stops=[],lifetimes=[];
const names=[];
const scanner=async (...args)=>{
  if(quarantine)throw Error('unavailable');
  return scan(...args);
};
async function onBlock({length,checkedMs}){
  blocks.push({length,checkedMs});
  if(intercept){
    const pause=intercept;
    intercept=null;
    pause.flushed.resolve();
    await pause.resume.promise;
  }
}
async function run(ctx){
  const {lab,people,origin,storage}=ctx;
  const {anna,ilya,vera,north,other}=people;
  const report={commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,test:'A19.1–4'};
  const raw=(url,method='GET',headers={},body)=>new Promise((resolve,reject)=>{
    const call=request(origin+url,{method,headers,ca:lab.ca,agent:false,signal:AbortSignal.timeout(60000)},res=>{
      const data=[];
      res.on('data',chunk=>data.push(chunk));
      res.on('error',()=>{});
      res.on('close',()=>resolve({body:Buffer.concat(data),status:res.statusCode,
        complete:res.complete,headers:res.headers}));
    });
    call.on('error',reject);
    call.end(body);
  });
  async function login(person){
    const start=await exchange(origin+'/login',lab.ca,'GET');
    assert.equal(start.status,303);
    const auth=await exchange(start.headers.location,lab.ca,'GET',{Cookie:person.client.cookie});
    assert.ok([302,303].includes(auth.status));
    const cb=await exchange(auth.headers.location,lab.ca,'GET',
      {Cookie:start.headers['set-cookie'][0].split(';')[0]});
    assert.equal(cb.status,303);
    const cookie=cb.headers['set-cookie'][0];
    assert.ok(cookie.includes('Secure') && cookie.includes('HttpOnly'));
    const headers={Cookie:cookie.split(';')[0],'X-PSina':'1'};
    const session=await raw('/session','GET',headers);
    assert.equal(session.status,200);
    const info=JSON.parse(session.body);
    assert.equal(info.person.id,person.id);
    return {...headers,'X-CSRF':info.csrf};
  }
  async function mutate(user,path,body,status=200,extra={},method='POST'){
    const buffer=Buffer.isBuffer(body)?body:Buffer.from(JSON.stringify(body));
    const reply=await raw(path,method,{...user,Origin:origin,'Content-Type':'application/json',
      'Content-Length':buffer.length,'Idempotency-Key':randomUUID(),...extra},buffer);
    assert.equal(reply.status,status);
    return reply.body.length?JSON.parse(reply.body):{};
  }
  let writer=await login(anna);
  const reader=await login(ilya),unrelated=await login(vera),guest=await login(other);
  const member=await login(people.admin);
  const linked=async()=>JSON.parse((await raw('/session','GET',member)).body).linked;
  assert.equal(await linked(),false);
  const adapter=async(action,body={})=>{
    const response=await people.admin.client.post('adapter',{action,installation:ctx.installation,...body});
    assert.equal(response.status,200);
    return response.body;
  };
  const {id,challenge}=await adapter('begin-link');
  await mutate(guest,'/link/prove',{id,challenge},404);
  const proofHeaders={'Idempotency-Key':randomUUID()};
  for(let n=0;n<2;n++)assert.equal((await mutate(member,'/link/prove',{id,challenge},200,proofHeaders)).id,id);
  assert.equal(await linked(),false);
  await adapter('consent',{id,accept:true,local_id:people.admin.id});
  const activate={'Idempotency-Key':randomUUID()};
  for(let n=0;n<2;n++)assert.ok((await mutate(member,'/link/activate',{id},200,activate)).linked);
  assert.equal(await linked(),true);
  assert.ok(!ctx.logs().includes(challenge) && !lab.logs().includes(challenge));
  report.firstLink=true;
  await ctx.login(north,403);
  const upload=(data,type='image/png',status=201,extra={})=>{
    const name='sensitive-'+randomUUID()+'.'+type.split('/')[1];
    names.push(name);
    return mutate(writer,'/files',data,status,{'X-Filename':name,'Content-Type':type,...extra});
  };
  const path=id=>'/shares/'+id;
  const content=id=>path(id)+'/content';
  const get=(user,id,headers={},method='GET')=>raw(content(id),method,{...user,...headers});
  const create=(file,hours=24,recipient=ilya.id,key=randomUUID(),expected=201)=>
    mutate(writer,'/shares',{file,hours,recipient},expected,{'Idempotency-Key':key});
  const revoke=id=>mutate(writer,path(id)+'/revoke',{});
  const closed=reply=>{
    assert.equal(reply.status,404);
    assert.equal(reply.body.length,0);
    for(const key of ['content-disposition','content-range','etag','last-modified','content-type'])
      assert.equal(reply.headers[key],undefined);
    assert.equal(Number(reply.headers['content-length']??0),0);
    assert.equal(reply.headers['cache-control'],'no-store');
  };
  let denials=0;
  async function deny(user,id){
    for(const reply of [await raw(path(id),'GET',user),await get(user,id),await get(user,id,{},'HEAD'),
        await get(user,id,{Range:'bytes=0-9'}),await get(user,id,{'If-None-Match':'*'})]){
      closed(reply);
      denials++;
    }
  }

  await upload(Buffer.alloc(0),'image/png',400);
  const pending=await upload(png,'image/png',202);
  assert.equal(pending.state,'quarantine');
  await create(pending.id,1,ilya.id,randomUUID(),404);
  quarantine=false;
  for(let n=0;n<2;n++){
    const retry=await mutate(writer,'/files/'+pending.id+'/retry',{});
    assert.equal(retry.id,pending.id);
    assert.equal(retry.state,'ready');
  }
  const broken=await upload(Buffer.from('unrecognized'));
  assert.equal(broken.state,'rejected');
  await create(broken.id,1,ilya.id,randomUUID(),404);
  const formats=[];
  let file;
  for(const [type,source] of [['image/jpeg',jpeg],['application/pdf',await makePDF()],
      ['image/png',largePNG(3*blockSize+71)]]){
    const item=await upload(source,type);
    assert.equal(item.state,'ready');
    const share=await create(item.id);
    const recipient=await get(reader,share.id);
    assert.ok(recipient.complete && recipient.status===200);
    assert.equal(hash(recipient.body),hash(source));
    assert.match(recipient.headers['content-disposition'],/^attachment;/);
    assert.equal(recipient.headers['content-type'],type);
    const etag=recipient.headers.etag;
    const head=await get(reader,share.id,{},'HEAD');
    assert.equal(Number(head.headers['content-length']),source.length);
    assert.equal(head.body.length,0);
    assert.equal((await get(reader,share.id,{'If-None-Match':etag})).status,304);
    const segment=await get(reader,share.id,{Range:'bytes=5-14','If-Range':etag});
    assert.equal(segment.status,206);
    assert.equal(hash(segment.body),hash(source.subarray(5,15)));
    assert.equal((await get(reader,share.id,{Range:'bytes='+source.length+'-'})).status,416);
    formats.push({type,bytes:source.length,hashMatched:true,partialBytes:segment.body.length});
    file=item.id;
  }
  let base=await create(file);
  for(const user of [{},writer,unrelated,guest,member])await deny(user,base.id);
  await deny(reader,randomUUID());
  closed(await raw('/files/'+file,'GET',reader));
  await mutate(guest,'/shares',{file,recipient:ilya.id},404);
  await mutate(writer,'/shares',{file,recipient:ilya.id},403,{'X-CSRF':'unrelated'});
  await mutate(writer,'/shares',{file,recipient:ilya.id},403,{Origin:lab.base});
  for(const hours of [1,24,168]){
    const key=randomUUID();
    const [item,twin]=await Promise.all([create(file,hours,ilya.id,key),create(file,hours,ilya.id,key)]);
    assert.deepEqual(twin,item);
    assert.equal(Date.parse(item.expires),clock+hours*3600000);
    await create(file,hours,vera.id,key,409);
    clock=Date.parse(item.expires)-1000;
    assert.equal((await get(reader,item.id,{},'HEAD')).status,200);
    clock+=1000;
    await deny(reader,item.id);
    clock-=1000;
    closed(await get(reader,item.id));
    clock+=1000;
    const repeat=await create(file,hours,ilya.id,key);
    assert.ok(repeat.id===item.id && repeat.expires===item.expires && repeat.state==='expired');
    const fresh=await create(file,hours);
    assert.notEqual(fresh.id,item.id);
    assert.equal((await get(reader,fresh.id,{},'HEAD')).status,200);
    await revoke(fresh.id);
    lifetimes.push({hours,before:200,at:404,unchanged:true});
  }
  await deny(reader,base.id);
  base=await create(file);
  const second=await upload(png,'image/png',201,{'X-File-Id':(await ctx.store.get(file)).file_id});
  assert.notEqual(file,second.id);
  closed(await raw('/files/'+second.id,'GET',reader));
  assert.equal((await get(reader,base.id,{},'HEAD')).headers['content-length'],String(3*blockSize+71));

  async function interrupt(kind,share,user,stop){
    const before=blocks.length;
    const gate=intercept={flushed:Promise.withResolvers(),resume:Promise.withResolvers()};
    const stream=get(user,share.id);
    let stopped;
    try{
      await Promise.race([gate.flushed.promise,stream.then(()=>{throw Error('no block');}),
        delay(30000,null,{ref:false}).then(()=>{throw Error('stalled');})]);
      await delay(120);
      await stop();
      stopped=performance.now();
    }finally{gate.resume.resolve();}
    const received=await stream;
    const ms=Math.ceil(performance.now()-stopped);
    assert.equal(received.status,200);
    assert.equal(received.complete,false);
    assert.equal(blocks.length-before,1);
    assert.equal(received.body.length,blockSize);
    assert.ok(ms<=5000);
    stops.push({kind,confirmedBlocks:1,received:received.body.length,afterStop:0,ms});
    closed(await get(user,share.id));
  }
  await interrupt('withdrawal',base,reader,()=>revoke(base.id));
  await revoke(base.id);
  await deny(reader,base.id);
  const again=await create(file);
  assert.notEqual(again.id,base.id);
  await interrupt('membership',again,reader,()=>ctx.exclude(ilya));
  await ctx.restoreMember(ilya);
  const rejoined=await login(ilya);
  await deny(rejoined,again.id);
  const live=await create(file,24,vera.id);
  await interrupt('issuer-offline',live,unrelated,()=>lab.shutdown());
  await lab.restart();
  assert.equal((await get(unrelated,live.id,{},'HEAD')).status,200);
  const deletion=()=>mutate(writer,'/files/'+file,Buffer.alloc(0),200,{},'DELETE');
  const removed=await deletion();
  assert.equal((await deletion()).receipt,removed.receipt);
  await deny(unrelated,live.id);
  const history=await storage.admin.query('SELECT * FROM files.share_events');
  assert.ok(history.rows.some(e=>e.action==='share.revoked'));
  const logs=ctx.logs()+lab.logs()+JSON.stringify(history.rows);
  assert.ok(names.every(s=>!logs.includes(s)) && !logs.includes(base.id+'/content') &&
    !logs.includes(writer.Cookie) && !logs.includes(reader['X-CSRF']));
  assert.ok(blocks.every(b=>b.length<=blockSize && b.checkedMs<5000));
  const metrics=ctx.metrics();
  await ctx.store.clean();
  const preRestore=await create(second.id,24,vera.id);
  const dir=dirname(storage.root);
  const archive=join(dir,'copy'),keyFile=join(dir,'key');
  mkdirSync(archive,{mode:0o700});
  writeFileSync(keyFile,randomBytes(32),{mode:0o600,flag:'wx'});
  const profile={...storage,now:()=>clock,archive,keyFile};
  await backup(profile);
  await revoke(preRestore.id);
  await deny(unrelated,preRestore.id);
  await restore(profile);
  await deny(unrelated,preRestore.id);
  await ctx.stop();
  await assert.rejects(ctx.restart(),{message:'unavailable'});
  const proof=await reconcile(profile);
  assert.ok(proof.verified && proof.epoch===2);
  await ctx.restart();
  writer=await login(anna);
  const newReader=await login(vera);
  await deny(newReader,preRestore.id);
  const replacement=await create(second.id,24,vera.id);
  assert.notEqual(replacement.id,preRestore.id);
  assert.equal(hash((await get(newReader,replacement.id)).body),hash(png));
  return {...report,formats,denials,lifetimes,stops,metrics,realRestore:true,
    deniedBytes:0,quarantineRetry:true,newVersionIndependent:true,rehireDenied:true};
}

const record=await withFiles(run,{now:()=>clock,scanner,onBlock});
const dir=join(process.env.RUNNER_TEMP,'a19');
mkdirSync(dir,{recursive:true});
writeFileSync(join(dir,'delivery.json'),JSON.stringify(record,null,2));
console.log(JSON.stringify(record));
