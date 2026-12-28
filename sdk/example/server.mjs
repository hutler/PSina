// HTTPS reference host. Provisioning, editing and assignment administration
// are process-local operations. Only the authenticated read surface is HTTP.
import {createServer} from 'node:https';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {createAccess,createClient,createProbe,validateManifest} from '../src/index.mjs';
import {createWiki} from './wiki.mjs';

const random=()=>randomBytes(32).toString('base64url');
const requireOk=value=>{if(!value)throw Error('denied');};
const cookie=(name,id)=>name+'='+id+'; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=300';
const read=(req,name)=>req.headers.cookie?.split(/;\s*/).find(v=>v.startsWith(name+'='))?.slice(name.length+1);

export async function serve({host,port,cert,key,studio,project,installation,description,secret,adapter,
                             database,localId,hostname=host}){
  const manifest=validateManifest(description);
  const managed=!!manifest.capabilities.permissions;
  requireOk(managed===Boolean(adapter) && (!managed || (typeof localId==='function' &&
    manifest.service_type==='studio.wiki' && manifest.capabilities.permissions.includes('article.read') &&
    manifest.capabilities.activity?.includes('article.updated') && manifest.capabilities.widgets?.includes('recent-items'))));
  const sid='__Host-s-'+installation,flow='__Host-f-'+installation;
  const attempts=new Map(),sessions=new Map(),revoked=new Map();
  let probe,rp,access,wiki,origin;
  function sweep(){
    for(const entries of [attempts,sessions,revoked])
      for(const [id,v] of entries)if(v.until<=Date.now())entries.delete(id);
  }
  const live=s=>s && sessions.get(s.id)===s && s.until>Date.now() && !revoked.has(s.claims.sid);
  async function allowed(person,item){
    const s=sessions.get(person);
    if(!live(s))return false;
    const sub=s.claims.sub,local=localId(sub);
    if(!local)return false;
    const result=await access.check({principal_id:sub,access_token:s.accessToken,local_id:local,
      project_id:project,object_type:'article',object_id:item.id,operation:'article.read'});
    return result && live(s) && localId(sub)===local;
  }
  async function handle(req,res){
    sweep();
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'");
    const reply=(status,data={},headers={})=>{
      res.writeHead(status,{'Content-Type':'application/json; charset=utf-8',...headers});
      res.end(JSON.stringify(data));
    };
    requireOk(req.headers.host===new URL(origin).host && req.url.startsWith('/'));
    if(probe && req.url==='/.well-known/psina/probe')return probe.handle(req,res);
    requireOk(rp);
    if(req.method==='POST' && req.url==='/backchannel'){
      requireOk(req.headers['content-type']?.split(';')[0]==='application/x-www-form-urlencoded');
      let raw='';
      for await(const part of req){raw+=part;requireOk(raw.length<=32768);}
      const form=new URLSearchParams(raw);
      requireOk(form.size===1);
      const claims=await rp.verifyLogout(form.get('logout_token'));
      revoked.set(claims.sid,{until:Date.now()+300000});
      for(const [id,s] of sessions)if(s.claims.sid===claims.sid)sessions.delete(id);
      return reply(200);
    }
    const session=sessions.get(read(req,sid));
    if(req.method==='POST' && req.url==='/logout'){
      requireOk(req.headers.origin===origin && live(session));
      sessions.delete(session.id);
      await rp.revoke(session.accessToken);
      return reply(200);
    }
    requireOk(req.method==='GET');
    if(req.url.startsWith('/callback?')){
      const token=read(req,flow),pending=attempts.get(token);
      attempts.delete(token);
      requireOk(pending);
      const result=await rp.finish(pending.attempt,origin+req.url);
      const {claims,accessToken}=result;
      requireOk((await rp.userinfo(accessToken)).sub===claims.sub && !revoked.has(claims.sid));
      const id=random();
      if(session)sessions.delete(session.id);
      sessions.set(id,{id,claims,accessToken,until:Math.min(claims.exp*1000,Date.now()+300000)});
      return reply(303,{}, {'Set-Cookie':cookie(sid,id),Location:origin+pending.path});
    }
    const article=/^\/activity\/([a-zA-Z0-9][a-zA-Z0-9_-]{0,95})$/.exec(req.url);
    requireOk(req.url==='/' || (managed && article));
    if(!live(session)){
      requireOk(attempts.size<512);
      const attempt=await rp.start(),id=random();
      attempts.set(id,{attempt,path:req.url,until:Date.now()+300000});
      return reply(303,{}, {'Set-Cookie':cookie(flow,id),Location:attempt.url});
    }
    requireOk((await rp.userinfo(session.accessToken)).sub===session.claims.sub && live(session));
    if(!managed)return reply(200,{signedIn:true});
    const result=article?await wiki.open(session.id,article[1]):await wiki.list(session.id);
    requireOk(result && live(session));
    reply(200,result);
  }
  const server=createServer({cert,key,minVersion:'TLSv1.3',requestTimeout:10000},(req,res)=>{
    handle(req,res).catch(()=>{if(res.headersSent)res.destroy();else res.writeHead(403).end();});
  });
  async function close(){
    probe?.close();sessions.clear();attempts.clear();
    if(server.listening){
      const done=once(server,'close');server.close();server.closeAllConnections();await done;
    }
    access?.close();wiki?.close();
  }
  try{
    server.listen(port,host);
    await once(server,'listening');
    origin=new URL('https://'+hostname+':'+server.address().port).origin;
    if(secret)probe=createProbe({manifest,studio,installation,origin,ip:host,cert,secret,adapterCert:adapter?.cert});
    if(managed){
      access=createAccess({...adapter,installation,project});
      // Portal requests carry a subject, never a browser cookie. Only an
      // already active local grant for this exact subject can authorize them.
      wiki=createWiki({installation,studio,project,database,check:async(person,item)=>{
        if(sessions.has(person))return allowed(person,item);
        for(const s of sessions.values())if(s.claims.sub===person && await allowed(s.id,item))return true;
        return false;
      }});
    }
    async function connect(options){
      requireOk(!rp);
      rp=await createClient({...options,redirectUri:origin+'/callback'});
      probe?.close();
    }
    return Object.freeze({origin,target:probe?.target,access,wiki,connect,close});
  }catch(e){await close();throw e;}
}
