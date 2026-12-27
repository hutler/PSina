// A22. The two real product sessions use distinct OIDC authorizations.
// Only non-sensitive transfer counters and a synthetic digest leave this lab.
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {request} from 'node:https';
import {exchange} from '../../scripts/account-lab.mjs';
import {peer} from '../../scripts/mtls.mjs';
import {openStore} from '../../files/store.mjs';
import {scan} from '../../files/scan.mjs';
import {startFiles} from '../../files/server.mjs';
import {registerFiles} from '../files/identity.mjs';
import {withFiles as withStorage} from '../files/database.mjs';
import {largePNG} from '../files/fixtures.mjs';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const fail=()=>Error('pilot_file_request');

async function exercise({lab,writer,artist,product},site,test){
  const {installation,authority,login,rp,options:{origin}}=site;
  const file=largePNG(1024**2),sha256=hash(file);
  const api=(path,headers={},method='GET',body)=>new Promise((resolve,reject)=>{
    const req=request(origin+path,{method,headers,agent:false,ca:lab.ca,signal:AbortSignal.timeout(20000)},
      async res=>{
        try{
          const parts=[];
          let n=0;
          for await(const part of res){
            if((n+=part.length)>file.length)throw fail();
            parts.push(part);
          }
          if(!res.complete)throw fail();
          resolve({status:res.statusCode,headers:res.headers,bytes:Buffer.concat(parts)});
        }catch{reject(fail());}
      });
    req.once('error',()=>reject(fail()));
    req.end(body);
  });
  function parse(response,status){
    assert.equal(response.status,status);
    try{return JSON.parse(response.bytes);}
    catch{throw fail();}
  }
  async function signIn(person,share){
    const start=await api('/login'+(share?'?share='+share:''));
    assert.ok(start.status===303 && start.headers.location.startsWith(lab.base+'/oidc/authorize?'));
    const auth=await exchange(start.headers.location,lab.ca,'GET',{Cookie:person.client.cookie});
    assert.ok([302,303].includes(auth.status) && auth.headers.location.startsWith(origin+'/callback?'));
    const cb=await exchange(auth.headers.location,lab.ca,'GET',
      {Cookie:start.headers['set-cookie'][0].split(';')[0]});
    assert.ok(cb.status===303 && cb.headers.location===(share?'/shares/'+share:'/'));
    const cookie=cb.headers['set-cookie'][0];
    assert.ok(cookie.includes('Secure') && cookie.includes('HttpOnly'));
    const headers={Cookie:cookie.split(';')[0],'X-PSina':'1'};
    const session=parse(await api('/session',headers),200);
    assert.ok(session.person.id===person.id && session.csrf);
    return {...headers,'X-CSRF':session.csrf};
  }
  const author=await signIn(writer);
  async function publish(path,bytes,headers={}){
    return parse(await api(path,{...author,Origin:origin,'Content-Type':'application/json',
      'Content-Length':bytes.length,'Idempotency-Key':randomUUID(),...headers},'POST',bytes),201);
  }
  const upload=await publish('/files',file,{'Content-Type':'image/png','X-Filename':randomUUID()+'.png'});
  assert.ok(upload.state==='ready' && upload.size===file.length);
  const share=await publish('/shares',Buffer.from(JSON.stringify({file:upload.id,recipient:artist.id,hours:24})));
  assert.ok(share.state==='active' && /^[a-f0-9-]{36}$/.test(share.id));
  const path='/shares/'+share.id,content=path+'/content';
  async function hidden(url,headers,method='GET'){
    const response=await api(url,headers,method);
    assert.equal(response.status,404);
    assert.equal(response.bytes.length,0);
    assert.equal(response.headers['cache-control'],'no-store');
    for(const key of ['content-type','content-range','content-disposition','etag','last-modified'])
      assert.ok(!response.headers[key]);
  }
  await hidden(content,{});
  await hidden(content,author);
  await hidden(content,await signIn(product));

  const channel=peer(lab,'e');
  async function snapshot(){
    await authority.sync();
    const response=await channel.post(installation,{action:'snapshot',schema_version:1});
    assert.ok(response.status===200 && response.body.installation===installation &&
      response.body.event_id===null && response.body.snapshot===true);
    return response.body;
  }
  const canRead=(state,who)=>state.assignments.some(row=>row.principal_id===who.id &&
    row.project_id===site.project && row.operation==='file.read');
  const initial=await snapshot();
  assert.ok(canRead(initial,artist) && canRead(initial,writer));
  const ownerSession=await login(writer);
  const pair={actor:writer.id,accessToken:ownerSession.accessToken,owner:writer.id,
    recipient:artist.id,operation:'share.create'};
  const {generation}=await authority(pair);
  const sessions=[];
  async function download(person){
    assert.ok(person.id===artist.id && person.client.cookie);
    const headers=await signIn(person,share.id);
    const {accessToken}=await login(person);
    assert.ok(sessions.every(s=>s.headers.Cookie!==headers.Cookie && s.read.accessToken!==accessToken));
    const read={actor:person.id,accessToken,operation:'file.read',owner:writer.id,recipient:person.id};
    assert.ok((await authority(read)).generation===generation);
    const info=parse(await api(path,headers),200);
    assert.ok(info.file===upload.id && info.owner===writer.id && info.size===file.length);
    const result=await api(content,headers);
    assert.ok(result.status===200 && result.bytes.length===file.length && hash(result.bytes)===sha256);
    assert.match(result.headers['content-disposition'],/^attachment;/);
    assert.equal(result.headers['content-type'],'image/png');
    sessions.push({headers,read});
    return {bytes:result.bytes.length,sha256,verified:true};
  }
  async function deny(restored=false){
    assert.ok(sessions.length>0);
    // Test the old address and cookies before requesting a fresh snapshot.
    for(const {headers,read} of sessions){
      await hidden(path,headers);
      await hidden(content,headers);
      await hidden(content,headers,'HEAD');
      await hidden(content,{...headers,Range:'bytes=0-31'});
      await hidden(content,{...headers,'If-None-Match':'*'});
      await assert.rejects(authority(read),{message:'denied'});
      await assert.rejects(rp.userinfo(read.accessToken));
    }
    await assert.rejects(authority(pair),{message:'denied'});
    const current=await snapshot();
    assert.ok(current.generation>initial.generation && current.sequence>initial.sequence &&
      !canRead(current,artist) && canRead(current,writer));
    if(restored)await assert.rejects(rp.userinfo(ownerSession.accessToken));
    else assert.ok((await rp.userinfo(ownerSession.accessToken)).sub===writer.id);
    return {sessions:sessions.length,tokens:sessions.length,closed:true,writerPreserved:true,
      writerTokenReset:restored,generationChanged:true,generation:current.generation};
  }
  return test({download,deny});
}

export async function withShare(ctx,test){
  const {lab,artist,writer,lead,admin,product,project}=ctx;
  assert.ok(project==='tide' && artist.id!==writer.id);
  const site=await registerFiles(lab,lead,admin,'e',product);
  for(const person of [writer,artist])await site.link(person);
  for(const person of [writer,artist])await site.assign(person);
  return withStorage(async db=>{
    const store=await openStore({...db,scan});
    const app=await startFiles({...site.options,store});
    try{return await exercise(ctx,site,test);}
    finally{await app.close();}
  });
}
