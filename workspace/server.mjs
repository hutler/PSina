// Dedicated HTTPS origin. The browser never receives an OIDC token or the
// operator's client credentials. Every protected read goes back to PSina.
import { createServer, request } from 'node:https';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createClient } from '../examples/oidc/client.mjs';

const random = () => randomBytes(32).toString('base64url');
const sessionCookie = '__Host-psina-workspace';
const attemptCookie = '__Host-psina-signin';
const cap = 4096;
const routes = new Map([
  ['GET /api/v1/workspace', 'workspace'],
  ['GET /api/v1/workspace/management', 'workspace/management'],
  ['POST /api/v1/workspace/open', 'workspace/open'],
  ['PUT /api/v1/workspace/preferences', 'workspace/preferences'],
  ['POST /api/v1/workspace/select', 'workspace'],
  ['POST /api/v1/extensions/installations', 'workspace/extensions/installations'],
]);
function cookie(name, value, seconds) {
  return name + '=' + value + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + seconds;
}
function readCookie(req, name) {
  const values = (req.headers.cookie ?? '').split(';').map(x => x.trim())
    .filter(x => x.startsWith(name + '='));
  return values.length === 1 ? values[0].slice(name.length + 1) : '';
}
function validate(ok) {
  if (!ok) throw Error('Invalid request');
}
async function bytes(stream, max = 65536) {
  const parts = [];
  let size = 0;
  for await (const part of stream) {
    size += part.length;
    validate(size <= max);
    parts.push(part);
  }
  return Buffer.concat(parts);
}
function serviceOrigin(value) {
  const url = new URL(value);
  validate(url.protocol === 'https:' && url.origin === value);
  return url;
}

async function core(issuer, ca, token, method, route, body) {
  const headers = { Authorization: 'Bearer ' + token, Accept: 'application/json' };
  if (body) headers['Content-Type'] = 'application/json';
  const upstream = await new Promise((ok, fail) => {
    const req = request(issuer + '/api/v1/' + route, {
      method, headers, ca, agent: false, rejectUnauthorized: true, signal: AbortSignal.timeout(15000)
    }, ok);
    req.once('error', fail);
    req.end(body);
  });
  const result = JSON.parse((await bytes(upstream, 2 ** 21)).toString('utf8'));
  validate(result.schema_version === 1 && result.request_id && result.data &&
    [200,202,400,401,403,409,429,503].includes(upstream.statusCode));
  return {status:upstream.statusCode, result};
}

export async function startWorkspace({origin, issuer, clientId, clientSecret, cert, key, ca, activity,
  host = '127.0.0.1'}) {
  const here = serviceOrigin(origin);
  validate(here.hostname !== serviceOrigin(issuer).hostname);
  const account = issuer + '/account';
  const redirectUri = origin + '/callback';
  const rp = await createClient({issuer, clientId, clientSecret, redirectUri, ca});
  const sessions = new Map();
  const attempts = new Map();
  const assets = new Map([['/', 'index.html', 'text/html'], ['/workspace.js', 'workspace.js', 'text/javascript'],
    ['/workspace.css', 'workspace.css', 'text/css']].map(([path, file, mime]) =>
    [path, {mime:mime + '; charset=utf-8', data:readFileSync(new URL('./public/' + file, import.meta.url))}]));
  function prune() {
    for (const map of [sessions, attempts]) {
      for (const [k,v] of map) if (v.until <= Date.now()) map.delete(k);
    }
  }
  const timer = setInterval(prune, 30000);
  timer.unref();
  const server = createServer({cert, key, minVersion:'TLSv1.2', requestTimeout:20000,
    headersTimeout:10000, maxHeaderSize:16384}, async (req, res) => {
    const send = (status, type, value, extra = {}) => {
      res.writeHead(status, {
        'Content-Type': type, 'Cache-Control':'no-store', 'Referrer-Policy':'no-referrer',
        'X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY',
        'Cross-Origin-Resource-Policy':'same-origin', 'Cross-Origin-Opener-Policy':'same-origin',
        'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
        'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'",
        ...extra
      });
      res.end(value);
    };
    const json = (code, value, extra) => send(code, 'application/json; charset=utf-8', JSON.stringify(value), extra);
    const reject = (status = 400) => {
      const state = ({400:'invalid',401:'unauthenticated',403:'denied',429:'limited',503:'unavailable'})[status];
      return json(status, {schema_version:1,request_id:randomUUID(),state,
        reason:status === 400 ? 'invalid_request' : state,data:{},account});
    };
    const go = (url, cookies) => send(303, 'text/plain', '', {Location:url, 'Set-Cookie':cookies});
    try {
      validate(req.headers.host === here.host && req.url.startsWith('/') && !req.url.startsWith('//'));
      for (const name of ['host','cookie','origin','x-psina','x-csrf','content-type'])
        validate((req.headersDistinct[name]?.length ?? 0) <= 1);
      const url = new URL(req.url, origin);
      validate(url.origin === origin && req.url === url.pathname + url.search && !req.headers.authorization);
      const path = url.pathname;
      const get = req.method === 'GET';
      if (get && assets.has(req.url)) {
        const {mime,data} = assets.get(req.url);
        return send(200, mime, data);
      }
      const id = readCookie(req, sessionCookie);
      const session = sessions.get(id);
      if (get && (path === '/login' || path.startsWith('/go/')) &&
          req.headers['sec-fetch-site'] === 'cross-site') return reject(403);
      if (get && req.url === '/login') {
        if (attempts.size >= cap || sessions.size >= cap) return reject(429);
        const binding = random();
        const attempt = await rp.start();
        attempts.set(binding,{attempt,until:Date.now()+300000});
        return go(attempt.url, cookie(attemptCookie,binding,300));
      }
      if (get && path === '/callback') {
        const binding = readCookie(req, attemptCookie);
        const login = attempts.get(binding);
        attempts.delete(binding);
        if (!login || login.until <= Date.now()) return reject(401);
        let auth;
        try {
          auth = await rp.finish(login.attempt, url.href);
          // A generic web client or token for another product cannot bootstrap a portal.
          const {status,result} = await core(issuer,ca,auth.accessToken,'GET','workspace');
          validate(status === 200 && result.data.person.id === auth.claims.sub);
        } catch { return reject(401); }
        const next = random();
        if (session) {
          sessions.delete(id);
          void rp.revoke(session.token).catch(() => {});
        }
        sessions.set(next,{token:auth.accessToken,subject:auth.claims.sub,sid:auth.claims.sid,
          until:auth.claims.exp*1000,csrf:random(),selection:0});
        return go('/',[cookie(sessionCookie,next,300),cookie(attemptCookie,'',0)]);
      }
      if (req.method === 'POST' && req.url === '/backchannel') {
        validate(req.headers['content-type']?.split(';')[0] === 'application/x-www-form-urlencoded');
        const form = new URLSearchParams((await bytes(req)).toString('utf8'));
        validate(form.size === 1 && form.get('logout_token'));
        const claims = await rp.verifyLogout(form.get('logout_token'));
        for (const [key, live] of sessions)
          if (live.subject === claims.sub && live.sid === claims.sid) sessions.delete(key);
        return send(204,'text/plain','');
      }
      if (!session || session.until <= Date.now()) {
        sessions.delete(id);
        return reject(401);
      }
      // Resolve the authoritative subject and current installation set on
      // both sides of a feed read. The browser never supplies either.
      async function scope(project,selection) {
        const live=()=>sessions.get(id)===session && session.until>Date.now() &&
          session.selection===selection && session.project===project;
        validate(activity && live() && typeof project==='string' && /^[A-Za-z0-9_-]{1,96}$/.test(project));
        const {status,result}=await core(issuer,ca,session.token,'GET','workspace?project='+project);
        validate(status===200 && live() && result.data.person.id===session.subject &&
          result.data.project===project);
        const installations=result.data.cards.filter(c=>c.can_open && c.state==='active' &&
          (!activity.matches || activity.matches(project,c))).map(c=>c.id);
        return {studio:activity.studio,person:session.subject,session:id,project,installations,live};
      }
      if (get && /^\/go\/[A-Za-z0-9_-]{43}$/.test(req.url)) {
        const jump = session.jump;
        if (!jump || jump.path !== req.url || jump.until <= Date.now()) return reject(403);
        delete session.jump;
        if(jump.activity){
          try{
            const ctx=await scope(jump.project,jump.selection);
            const target=await activity.open(ctx,jump.activity);
            validate(target.installation===jump.installation);
            const data=Buffer.from(JSON.stringify({project:jump.project,installation:target.installation}));
            const current=await core(issuer,ca,session.token,'POST','workspace/open',data);
            validate(current.status===200 && ctx.live() && jump.until>Date.now());
            if(target.view){
              const {summary}=await import('./summary.mjs');
              validate(ctx.live());
              return send(200,'text/html; charset=utf-8',summary(target.view));
            }
            const base=new URL(current.result.data.url);
            const location=new URL(target.path,base);
            validate(base.protocol==='https:' && base.href===base.origin+'/' && base.origin===location.origin);
            return send(303,'text/plain','',{Location:location.href});
          }catch{return reject(403);}
        }
        const current = await core(issuer,ca,session.token,'POST','workspace/open',jump.body);
        if (sessions.get(id) !== session || session.selection !== jump.selection ||
            session.until <= Date.now() || jump.until <= Date.now() || current.status !== 200 ||
            current.result.data.url !== jump.destination) return reject(403);
        return send(303,'text/plain','',{Location:jump.destination});
      }
      if (req.headers['x-psina'] !== '1' || (req.headers.origin && req.headers.origin !== origin))
        return reject(403);
      const initial = get && path === '/api/v1/workspace';
      const csrf = req.headers['x-csrf'];
      if ((!initial || csrf !== undefined) && csrf !== session.csrf)
        return reject(initial ? 401 : 403);
      if (!get && (req.headers.origin !== origin || req.headers['content-type']?.split(';')[0] !== 'application/json'))
        return reject(403);
      if (req.method === 'POST' && req.url === '/logout') {
        sessions.delete(id);
        const headers = {'Set-Cookie':[cookie(sessionCookie,'',0),cookie(attemptCookie,'',0)]};
        await rp.revoke(session.token).catch(() => {});
        return json(200,{schema_version:1,request_id:randomUUID(),state:'ok',reason:'ok',data:{},account},headers);
      }
      if(activity && req.method==='POST' &&
          ['/api/v1/workspace/activity','/api/v1/workspace/activity/open'].includes(req.url)){
        const open=path.endsWith('/open');
        const input=JSON.parse((await bytes(req,2048)).toString('utf8'));
        const fields=open?['project','id']:['project','cursor','source','limit'];
        validate(input && Object.keys(input).every(k=>fields.includes(k)));
        const {project}=input,selection=session.selection;
        try{
          const ctx=await scope(project,selection);
          const result=open?await activity.open(ctx,input.id):await activity.page(ctx,input);
          const latest=await scope(project,selection);
          validate(JSON.stringify(latest.installations)===JSON.stringify(ctx.installations));
          if(!open)return json(200,{schema_version:1,request_id:randomUUID(),state:'ok',reason:'ok',data:result});
          session.jump={path:'/go/'+random(),selection,project,activity:input.id,
            installation:result.installation,until:Date.now()+30000};
          return json(200,{schema_version:1,request_id:randomUUID(),state:'ok',reason:'ok',data:{url:session.jump.path}});
        }catch{return reject(sessions.get(id)===session?403:401);}
      }
      let route = routes.get(req.method + ' ' + path);
      if (req.method === 'POST' &&
        /^\/api\/v1\/extensions\/installations\/[A-Za-z0-9][A-Za-z0-9_-]{0,95}\/(apply|plan|status)$/.test(path))
        route = 'workspace/' + path.slice('/api/v1/'.length);
      validate(route && (!url.search || get));
      let method = req.method;
      let body = get ? undefined : await bytes(req);
      const select = path === '/api/v1/workspace/select';
      const currentSelection = session.selection;
      let selection;
      if (get || select) {
        let project;
        if (select) {
          const input = JSON.parse(body.toString('utf8'));
          validate(Object.keys(input).length === 1 && typeof input.project === 'string');
          project = input.project;
          selection = ++session.selection;
          method = 'GET';
          body = undefined;
        } else if (url.search) {
          validate(url.searchParams.size === 1 && url.searchParams.has('project'));
          project = url.searchParams.get('project');
        } else if (initial) project = session.project;
        if (project !== undefined) {
          validate(/^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(project));
          route += '?project=' + project;
        }
      }
      let reply;
      try { reply = await core(issuer,ca,session.token,method,route,body); }
      catch { return reject(503); }
      if (sessions.get(id) !== session || session.until <= Date.now()) return reject(401);
      const {status,result} = reply;
      if (status === 401) {
        sessions.delete(id);
        return reject(401);
      }
      if (initial || select) {
        if (select && selection !== session.selection) return reject(403);
        if (status === 200) {
          validate(result.data.person.id === session.subject);
          if (select) session.project = result.data.project;
          if(activity){
            result.data.activity=true;
            if(!select && !url.search && session.selection===currentSelection)session.project=result.data.project??undefined;
          }
          result.csrf = session.csrf;
          result.account = account;
        } else if (status === 403 && !select && !url.search) {
          delete session.project;
        }
      }
      if (route === 'workspace/open' && status === 200) {
        const destination = new URL(result.data.url);
        validate(destination.protocol === 'https:' && result.data.url === destination.origin + '/');
        if (session.selection !== currentSelection) return reject(403);
        // Never navigate to a browser-supplied absolute URL. The handle can
        // only be consumed by this session, once, within thirty seconds.
        session.jump = {path:'/go/'+random(),body,selection:currentSelection,
          until:Date.now()+30000,destination:result.data.url};
        result.data.url = session.jump.path;
      }
      return json(status,result);
    } catch { return reject(); }
  });
  await new Promise((ok,fail) => {
    server.once('error', fail);
    server.listen(Number(here.port || 443), host, ok);
  });
  return {origin,async close() {
    clearInterval(timer);
    sessions.clear();
    attempts.clear();
    const closed = new Promise(done => server.close(done));
    server.closeAllConnections();
    await closed;
  }};
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    const file = path => {validate(isAbsolute(path));return readFileSync(path);};
    const config = JSON.parse(file(process.argv[2]));
    const registration = JSON.parse(file(config.registration_file));
    const activity=config.activity_file===undefined ? undefined :
      (await import('../activity/runtime.mjs')).loadActivity(config.activity_file);
    const app = await startWorkspace({origin:config.origin,issuer:config.issuer,host:config.host,activity,
      clientId:registration.client_id,clientSecret:registration.client_secret,
      ca:file(config.ca_file),cert:file(config.certificate_file),key:file(config.key_file)});
    const stop=async()=>{await app.close();await activity?.close();};
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
    console.log('PSina workspace ready');
  } catch {
    console.error('PSina workspace startup failed');
    process.exitCode = 1;
  }
}
