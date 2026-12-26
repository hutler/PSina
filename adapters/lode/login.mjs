// Lode client PKCE and PSina web-client PKCE are independent. The browser
// carries one-use codes, never a PSina access token or a Lode credential.
import {createServer} from 'node:http';
import {createServer as secure} from 'node:https';
import {randomBytes,createHash} from 'node:crypto';
import {requireValid as check,listen,close,readBody,json} from './bridge.mjs';
const opaque=v=>typeof v==='string' && /^[a-zA-Z0-9_-]{43}$/.test(v);
function redirect(res,url) {
  res.writeHead(303,{'Cache-Control':'no-store','Referrer-Policy':'no-referrer',Location:url});
  res.end();
}
function denied(res) {
  json(res,401,{code:'unauthenticated',message:'Sign in again with PSina',
    details:{reason:'reauthentication_required',source:'psina'}});
}
export async function gateway({adapter,site,tls,port=0,apiTls}) {
  const {rp,redirectUri}=site;
  const callback=new URL(redirectUri);
  const attempts=new Map(),codes=new Map();
  function prune() {
    for(const map of [attempts,codes]) {
      for(const [key,item] of map) if(item.until<=Date.now()) map.delete(key);
    }
  }
  function consume(map,key) {
    const value=map.get(key);
    map.delete(key);
    check(value && value.until>Date.now());
    return value;
  }
  const callbackServer=secure(tls,async(req,res)=>{
    try {
      check(req.headers.host===callback.host && req.url.startsWith('/'));
      const url=new URL(req.url,callback);
      check(url.origin===callback.origin);
      if(req.method==='POST' && req.url==='/backchannel') {
        const input=new URLSearchParams((await readBody(req,32768)).toString());
        check(input.size===1);
        await adapter.backchannel(await rp.verifyLogout(input.get('logout_token')));
        res.writeHead(200).end();
        return;
      }
      check(req.method==='GET' && url.pathname==='/callback');
      const pending=consume(attempts,url.searchParams.get('state'));
      const login=await rp.finish(pending.attempt,url.href);
      const code=randomBytes(32).toString('base64url');
      codes.set(code,{login,challenge:pending.challenge,until:Date.now()+30000});
      const next=new URL(pending.returnTo);
      next.searchParams.set('state',pending.state);
      next.searchParams.set('code',code);
      redirect(res,next.href);
    } catch {denied(res);}
  });
  const handler=async(req,res)=>{
    try {
      prune();
      check(req.headers.host===new URL(origin).host && req.url.startsWith('/'));
      const url=new URL(req.url,origin);
      check(url.origin===origin);
      if(req.method==='GET' && req.url==='/api/v1/info') {
        const info=await adapter.info();
        return json(res,200,{...info,sso:{label:'PSina',password_login:false}});
      }
      if(req.method==='GET' && url.pathname==='/api/v1/auth/sso/start') {
        const q=url.searchParams;
        const state=q.get('state'),challenge=q.get('code_challenge'),returnTo=q.get('redirect_uri');
        check(attempts.size+codes.size<256 && q.get('code_challenge_method')==='S256' &&
          new Set(q.keys()).size===q.size && opaque(state) && opaque(challenge) &&
          /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/lode-sso$/.test(returnTo) &&
          Number(new URL(returnTo).port)>=1024);
        const attempt=await rp.start();
        attempts.set(attempt.state,{attempt,challenge,state,returnTo,until:Date.now()+300000});
        return redirect(res,attempt.url);
      }
      if(req.method==='POST' && req.url==='/api/v1/auth/sso/token') {
        check(req.headers['content-type']?.startsWith('application/json'));
        const {code,code_verifier}=JSON.parse(await readBody(req));
        check(opaque(code) && opaque(code_verifier));
        const pending=consume(codes,code);
        check(createHash('sha256').update(code_verifier).digest('base64url')===pending.challenge);
        return json(res,200,await adapter.signIn(site,pending.login));
      }
      const token=/^Bearer ([^\s]+)$/.exec(req.headers.authorization)?.[1];
      check(token);
      if(req.method==='GET' && req.url==='/api/v1/auth/whoami') {
        return json(res,200,{...await adapter.whoami(token),source:'psina'});
      }
      const match=/^\/api\/v1\/tokens\/([1-9]\d*)$/.exec(req.url);
      if(req.method==='DELETE' && match) {
        await adapter.logout(token,Number(match[1]));
        res.writeHead(204).end();
        return;
      }
      json(res,403,{code:'permission_denied',message:'Outside the approved scope'});
    } catch {denied(res);}
  };
  const server=apiTls?secure(apiTls,handler):createServer(handler);
  check(callback.protocol==='https:' && callback.hostname==='127.0.0.1' && Number(callback.port)>=1024);
  await listen(callbackServer,Number(callback.port));
  let origin;
  try {origin=(apiTls?'https':'http')+'://127.0.0.1:'+await listen(server,port);}
  catch(e) {await close(callbackServer);throw e;}
  const timer=setInterval(prune,30000).unref();
  return {origin,async close(){
    clearInterval(timer);
    await Promise.all([close(server),close(callbackServer)]);
    attempts.clear();codes.clear();
  }};
}
