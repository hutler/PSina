import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createServer} from 'node:https';
import {createClient} from '../examples/oidc/client.mjs';
import {transfers,requireThat,uuid} from './shares.mjs';
import {download} from './download.mjs';

const random=()=>randomBytes(32).toString('base64url');
const sessionCookie='__Host-psina-files',attemptCookie=sessionCookie+'-attempt';
const cookie=(key,value,ttl=300)=>key+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+ttl;
function readCookie(req,key){
  const values=(req.headers.cookie??'').split(';').map(s=>s.trim()).filter(s=>s.startsWith(key+'='));
  return values.length===1?values[0].slice(key.length+1):null;
}
const validate=ok=>requireThat(ok,'invalid_request');
async function text(req){
  const parts=[];
  let n=0;
  for await(const part of req){n+=part.length;validate(n<=16384);parts.push(part);}
  return Buffer.concat(parts).toString('utf8');
}
async function input(req){
  validate(req.headers['content-type']?.split(';')[0]==='application/json');
  const obj=JSON.parse(await text(req));
  validate(obj && typeof obj==='object' && !Array.isArray(obj));
  return obj;
}
const summary=v=>({id:v.id,fileId:v.file_id,name:v.name,type:v.media_type,
  size:v.size,state:v.status,expires:new Date(v.expires_at).toISOString()});

export async function startFiles({host='127.0.0.1',origin,issuer,cert,key,ca,clientId,clientSecret,
  authority,project,store,now=Date.now,onBlock,log=()=>{},hours}){
  const here=new URL(origin);
  validate(here.protocol==='https:' && here.origin===origin && here.hostname!==new URL(issuer).hostname);
  const rp=await createClient({issuer,clientId,clientSecret,redirectUri:origin+'/callback',ca});
  const shares=transfers({store,project,now,hours});
  const sessions=new Map(),attempts=new Map();
  const assets=new Map([['/','index.html','text/html'],['/files.css','files.css','text/css'],
    ['/files.js','files.js','text/javascript']].map(([path,name,type])=>
      [path,{type,body:readFileSync(new URL('./public/'+name,import.meta.url))}]));
  const metrics={requests:0,refusals:0,interrupted:0,checks:0,lastConfirmed:0,maxCheckMs:0};
  let active=0,uploading=0;
  const prune=setInterval(()=>{
    for(const map of [sessions,attempts])for(const [id,s] of map)if(s.until<=Date.now())map.delete(id);
  },30000);
  prune.unref();

  async function handle(req,res){
    for(const [k,v] of Object.entries({
      'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',
      'Cross-Origin-Resource-Policy':'same-origin','Cross-Origin-Opener-Policy':'same-origin',
      'X-Frame-Options':'DENY','Permissions-Policy':'camera=(), microphone=(), geolocation=()',
      'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'"
    }))res.setHeader(k,v);
    const send=(status,body='',headers={})=>res.writeHead(status,headers).end(body);
    const json=(data,status=200)=>send(status,JSON.stringify(data),{'Content-Type':'application/json; charset=utf-8'});
    const go=(location,cookies)=>send(303,'',{Location:location,'Set-Cookie':cookies});
    const get=req.method==='GET',post=req.method==='POST',head=req.method==='HEAD';
    const protectedRead=(get||head) && /^\/(shares|files)\//.test(req.url);
    try {
      validate(req.headers.host===here.host && !req.headers.authorization && req.url.startsWith('/'));
      for(const field of ['host','cookie','origin','x-psina','x-csrf','x-filename','idempotency-key','content-type','range'])
        validate((req.headersDistinct[field]?.length??0)<=1);
      const url=new URL(req.url,origin),path=url.pathname;
      validate(url.origin===origin && req.url===path+url.search);
      const parts=path.slice(1).split('/'),[kind,id,op]=parts;
      const link=kind==='shares' && uuid(id) && parts.length===2;
      if(get && (assets.has(path)||(link && !req.headers['x-psina'] && req.headers.accept?.includes('text/html')))){
        validate(!url.search);
        const asset=assets.get(link?'/':path);
        return send(200,asset.body,{'Content-Type':asset.type+'; charset=utf-8'});
      }
      if(get && req.url==='/readyz'){
        await store.epoch();
        requireThat(metrics.lastConfirmed>0 && Date.now()-metrics.lastConfirmed<30000,'unavailable');
        return json({ready:true});
      }
      const sid=readCookie(req,sessionCookie);
      if(get && path==='/login'){
        const share=url.searchParams.get('share');
        validate(!url.search || (url.searchParams.size===1 && uuid(share)));
        requireThat(attempts.size<512 && sessions.size<2048,'quota');
        const binding=random(),attempt=await rp.start();
        attempts.set(binding,{attempt,share,until:Date.now()+300000});
        return go(attempt.url,cookie(attemptCookie,binding));
      }
      if(get && path==='/callback'){
        const binding=readCookie(req,attemptCookie);
        const login=attempts.get(binding);
        attempts.delete(binding);
        if(!login || login.until<=Date.now())return send(401);
        let auth;
        try{
          auth=await rp.finish(login.attempt,url.href);
          await authority({operation:'session',actor:auth.claims.sub,accessToken:auth.accessToken});
        }catch{return send(401);}
        sessions.delete(sid);
        const next=random();
        sessions.set(next,{actor:auth.claims.sub,accessToken:auth.accessToken,sid:auth.claims.sid,
          until:auth.claims.exp*1000,csrf:random()});
        return go(login.share?'/shares/'+login.share:'/',[cookie(sessionCookie,next),cookie(attemptCookie,'',0)]);
      }
      validate(!url.search);
      if(post && path==='/backchannel'){
        validate(req.headers['content-type']?.split(';')[0]==='application/x-www-form-urlencoded');
        const body=new URLSearchParams(await text(req));
        validate(body.size===1 && body.get('logout_token'));
        const claims=await rp.verifyLogout(body.get('logout_token'));
        for(const [k,s] of sessions)if(s.sid===claims.sid && s.actor===claims.sub)sessions.delete(k);
        return send(204);
      }
      const session=sessions.get(sid);
      const live=()=>session && sessions.get(sid)===session && session.until>Date.now();
      if(!live())return send(protectedRead?404:401);
      const {actor,accessToken,csrf}=session;
      const check=async (operation,owner,recipient)=>{
        requireThat(live());
        const start=performance.now();
        const decision=await authority({actor,accessToken,operation,owner,recipient});
        requireThat(live());
        metrics.checks++;
        metrics.lastConfirmed=Date.now();
        metrics.maxCheckMs=Math.max(metrics.maxCheckMs,Math.ceil(performance.now()-start));
        return decision;
      };
      const user={actor,check,live};
      requireThat(!req.headers.origin||req.headers.origin===origin,'csrf');
      if((get||head) && kind==='shares' && uuid(id) && op==='content' && parts.length===3){
        requireThat(!['cross-site','same-site'].includes(req.headers['sec-fetch-site']));
        return await download({req,res,user,id,shares,store,onBlock});
      }
      requireThat(req.headers['x-psina']==='1');
      if(get && path==='/session'){
        const data=await shares.dashboard(user,()=>authority.recipients({actor,accessToken}));
        requireThat(live());
        return json({...data,csrf});
      }
      if(get && link)return json(shares.metadata(await shares.authorize(user,id)));
      const own=async()=>{
        await check('file.upload',actor);
        const v=await store.get(id);
        requireThat(v && v.owner===actor && v.project===project);
        return v;
      };
      if(get && kind==='files' && parts.length===2 && uuid(id))return json(summary(await own()));
      if(!post && req.method!=='DELETE')return send(404);
      requireThat(req.headers.origin===origin && req.headers['x-csrf']===csrf,'csrf');
      const idem=req.headers['idempotency-key'];
      validate(uuid(idem));
      if(post && path==='/link/prove'){
        const attempt=await input(req);
        validate(uuid(attempt.id) && Object.keys(attempt).length===2 &&
          typeof attempt.challenge==='string' && /^[a-f0-9]{64}$/.test(attempt.challenge));
        const digest=createHash('sha256').update(attempt.challenge).digest('hex');
        if(session.proof?.key===idem){
          requireThat(session.proof.id===attempt.id && session.proof.digest===digest,'conflict');
          requireThat((await check('session')).attempt===attempt.id);
        }else{
          await authority.prove({actor,accessToken,id:attempt.id,challenge:attempt.challenge});
          session.proof={key:idem,id:attempt.id,digest};
        }
        return json({id:attempt.id});
      }
      if(post && path==='/link/activate'){
        const attempt=await input(req);
        validate(uuid(attempt.id) && Object.keys(attempt).length===1);
        await authority.activate({actor,accessToken,id:attempt.id,receiptId:idem});
        delete session.proof;
        return json({linked:true});
      }
      if(post && path==='/logout'){
        sessions.delete(sid);
        await rp.revoke(accessToken).catch(()=>{});
        return send(204,'',{'Set-Cookie':cookie(sessionCookie,'',0)});
      }
      if(post && path==='/files'){
        requireThat(uploading<4,'quota');
        const size=Number(req.headers['content-length']);
        validate(Number.isSafeInteger(size) && size>0 && req.headers['x-filename']);
        if(size>store.policy.maxBytes)return send(413,'',{Connection:'close'});
        const name=decodeURIComponent(req.headers['x-filename']);
        uploading++;
        try{
          const version=await store.upload({project,owner:actor,name,size,mediaType:req.headers['content-type'],
            fileId:req.headers['x-file-id']??null,idempotencyKey:idem,stream:req,
            authorize:async()=>{await check('file.upload',actor);return true;}});
          await check('file.upload',actor);
          return json(summary(version),version.status==='quarantine'?202:201);
        }finally{uploading--;}
      }
      if(post && path==='/shares')return json(await shares.create(user,await input(req),idem),201);
      if(kind==='files' && uuid(id)){
        if(req.method==='DELETE' && parts.length===2){
          await check('file.upload',actor);
          const deleted=await store.remove(id,actor);
          return json({receipt:deleted.receipt,state:'deleted'});
        }
        if(post && op==='retry' && parts.length===3){
          validate(!Object.keys(await input(req)).length);
          await own();
          return json(summary(await store.retry(id)));
        }
      }
      if(post && kind==='shares' && uuid(id) && op==='revoke' && parts.length===3){
        validate(!Object.keys(await input(req)).length);
        return json(await shares.revoke(user,id));
      }
      return send(404);
    }catch(error){
      if(res.headersSent || res.destroyed){
        metrics.interrupted++;
        res.destroy();
        return;
      }
      const status=protectedRead?404:({invalid_request:400,too_large:413,quota:429,
        conflict:409,csrf:403,denied:404})[error.message]??(error instanceof SyntaxError||error instanceof URIError?400:503);
      return send(status);
    }
  }

  const server=createServer({key,cert,minVersion:'TLSv1.3',requestTimeout:95000,headersTimeout:12000,
    maxHeaderSize:16384},async(req,res)=>{
    active++;
    metrics.requests++;
    try{
      if(active>64)return res.writeHead(503,{'Cache-Control':'no-store'}).end();
      await handle(req,res);
    }catch{res.destroy();}
    finally{
      active--;
      if(res.statusCode>=400)metrics.refusals++;
      log(JSON.stringify({status:res.statusCode,interrupted:res.destroyed&&!res.writableFinished}));
    }
  });
  server.maxConnections=128;
  server.setTimeout(30000,s=>s.destroy());
  async function sync(){
    await authority.sync();
    metrics.lastConfirmed=Date.now();
  }
  await sync();
  await store.clean();
  await new Promise((ok,fail)=>{server.once('error',fail);server.listen(Number(here.port||443),host,ok);});
  const poll=setInterval(()=>sync().catch(()=>{metrics.refusals++;}),5000);
  const clean=setInterval(()=>store.clean().catch(()=>{metrics.refusals++;}),3600000);
  return {origin,metrics:()=>({...metrics}),async close(){
    for(const timer of [prune,poll,clean])clearInterval(timer);
    sessions.clear();
    attempts.clear();
    const done=new Promise(resolve=>server.close(resolve));
    server.closeAllConnections();
    await done;
  }};
}
