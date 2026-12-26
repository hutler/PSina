// Trusted product process. Only loded owns its database. One bridge per
// installation, with no credential persistence or offline login fallback.
import {createServer} from 'node:http';
import {createHash,createHmac,randomUUID,timingSafeEqual} from 'node:crypto';

export function requireValid(condition) {
  if (!condition) throw new Error('Lode access refused');
}
export async function readBody(req,limit=16384) {
  const parts=[];
  let size=0;
  for await (const part of req) {
    size+=part.length;
    requireValid(size<=limit);
    parts.push(part);
  }
  return Buffer.concat(parts);
}
export function json(res,status,body) {
  res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});
  res.end(JSON.stringify(body));
}
export function listen(server,port=0) {
  return new Promise((ok,fail)=>{
    server.once('error',fail);
    server.listen(port,'127.0.0.1',()=>ok(server.address().port));
  });
}
export function close(server) {
  return new Promise(resolve=>{server.close(resolve);server.closeAllConnections();});
}
const hash=value=>createHash('sha256').update(value).digest('hex');
function principalNumber(id) {
  const n=Number(id);
  requireValid(Number.isSafeInteger(n) && n>0 && String(n)===id);
  return n;
}
const who='/api/v1/auth/whoami';
export function bridge({installation,port,secret}) {
  requireValid(/^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(installation) &&
    Number.isInteger(port) && port>0 && port<=65535 && /^[0-9a-f]{64}$/.test(secret));
  const upstream='http://127.0.0.1:'+port;
  const sessions=new Map(),tokens=new Map();
  const mac=(purpose,data)=>createHmac('sha256',Buffer.from(secret,'hex')).update(purpose+'\n').update(data).digest();
  async function call(path,token,body) {
    const response=await fetch(upstream+path,{
      method:body?'POST':'GET',redirect:'error',signal:AbortSignal.timeout(6000),
      headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},
      body:body?JSON.stringify(body):undefined
    });
    if(!response.ok) throw Object.assign(new Error('Lode denied '+path),{status:response.status});
    return response.json();
  }
  const internal=body=>call('/_psina',secret,body);
  function drop(id) {
    const s=sessions.get(id);
    if (s) tokens.delete(s.hash);
    sessions.delete(id);
  }
  function invalidate() {
    sessions.clear();
    tokens.clear();
  }
  const authorization=createServer({requestTimeout:3000},async(req,res)=>{
    try {
      requireValid(req.method==='POST' && req.url==='/authorize');
      const raw=await readBody(req);
      const sig=req.headers['x-lode-psina-signature'];
      requireValid(/^[a-f0-9]{64}$/.test(sig) &&
        timingSafeEqual(mac('request',raw),Buffer.from(sig,'hex')));
      const q=JSON.parse(raw);
      const s=sessions.get(q.session_id);
      requireValid(q.installation===installation && s && q.subject===s.subject &&
        q.principal_id===s.principal && q.method==='GET' && q.path===who &&
        q.token_id===s.tokenId && Date.now()<s.expires);
      if(!await s.check().catch(()=>false)) {
        drop(q.session_id);
        throw new Error('Session no longer authorized');
      }
      requireValid(sessions.get(q.session_id)===s && Date.now()<s.expires);
      json(res,200,{allow:true,proof:mac('allow',raw).toString('hex')});
    } catch {json(res,403,{allow:false});}
  });
  async function identify(token) {
    const {principal_id}=await internal({action:'identify',token});
    requireValid(Number.isSafeInteger(principal_id) && principal_id>0);
    return String(principal_id);
  }
  async function link(principal,subject) {
    requireValid((await internal({action:'link',principal_id:principalNumber(principal),subject})).ok);
  }
  async function mode(mode,pilot=[]) {
    invalidate();
    requireValid((await internal({action:'mode',mode,pilot:pilot.map(principalNumber)})).ok);
  }
  async function signIn({rp,client,local_id,project,loginTarget,send},login) {
    const {claims,accessToken}=login;
    const subject=claims.sub;
    requireValid((await rp.userinfo(accessToken)).sub===subject);
    const belongs=row=>row.local_id===local_id && row.principal_id===subject && row.project_id===project;
    const key=row=>JSON.stringify([row.request_id,row.version,row.object_type,row.object_id,row.operation]);
    const initial=new Set(client.state().assignments.filter(belongs).map(key));
    const check=async (target=loginTarget)=>{
      const {generation,sequence,reconcile,pendingAck,assignments}=client.state();
      if (reconcile || pendingAck) return false;
      // Re-granting the same scope creates a new request. An unused session
      // must not regain it even if no access check happened during revocation.
      const current=t=>assignments.some(row=>belongs(row) && initial.has(key(row)) &&
        row.operation===t.operation && row.object_id===t.object_id && row.object_type===t.object_type);
      if (!current(loginTarget) || !current(target)) return false;
      const answer=await send({...target,action:'check',principal_id:subject,local_id,project_id:project,
        access_token:accessToken,generation,sequence});
      const latest=client.state();
      return answer.allowed===true && answer.generation===generation && answer.sequence===sequence &&
        latest.generation===generation && latest.sequence===sequence && !latest.reconcile && !latest.pendingAck;
    };
    const expires=Math.min(claims.exp*1000,Date.now()+300000);
    for(const [id,s] of sessions) if(s.expires<=Date.now()) drop(id);
    requireValid(sessions.size<4096 && await check() && Date.now()<expires);
    const session_id=randomUUID();
    const issued=await internal({action:'session',subject,session_id});
    requireValid(String(issued.principal_id)===local_id && Boolean(issued.token));
    const s={subject,principal:issued.principal_id,sid:claims.sid,expires,check,
      tokenId:issued.token_id,hash:hash(issued.token)};
    sessions.set(session_id,s);
    tokens.set(s.hash,session_id);
    try {
      const me=await call(who,issued.token);
      requireValid(me.principal.kind==='user' && me.token_id===s.tokenId);
      return {token:issued.token,principal:me.principal};
    } catch {
      drop(session_id);
      await internal({action:'revoke',session_id});
      throw new Error('Session rejected');
    }
  }
  async function logout(token,id) {
    const session_id=tokens.get(hash(token));
    const s=sessions.get(session_id);
    requireValid(s && s.tokenId===id);
    drop(session_id);
    requireValid((await internal({action:'revoke',session_id})).ok);
  }
  async function backchannel({sub,sid}) {
    for(const [session_id,s] of sessions) if(s.subject===sub && s.sid===sid) {
      drop(session_id);
      await internal({action:'revoke',session_id});
    }
  }
  return {
    identify,link,mode,signIn,logout,backchannel,
    work:body=>call('/_psina/work',secret,body),
    receipt:body=>call('/_psina/receipt',secret,body),
    async read(token,target,selection) {
      const id=tokens.get(hash(token)),s=sessions.get(id);
      const expires_at_ms=Date.now()+5000;
      requireValid(s && target.operation==='revision.read' &&
        (await call(who,token)).token_id===s.tokenId && await s.check(target) &&
        sessions.get(id)===s && Date.now()<Math.min(s.expires,expires_at_ms));
      return call('/_psina/work',secret,{...selection,subject:s.subject,agent:null,
        operation:'revision.read',request_id:randomUUID(),decision_id:randomUUID(),
        expires_at_ms:Math.min(s.expires,expires_at_ms)});
    },
    info:()=>call('/api/v1/info'),
    whoami:async token=>{requireValid(tokens.has(hash(token)));return call(who,token);},
    listen:port=>listen(authorization,port),
    close:()=>{invalidate();return close(authorization);}
  };
}
