// One HTTPS product instance. Maps are per-process demo storage, not a shared session store.
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:https';
import { createClient } from './client.mjs';

const random = () => randomBytes(32).toString('base64url');
const freshUntil = seconds => Date.now() + seconds * 1000;

function readCookie(request, name) {
  const values = (request.headers.cookie || '').split(';').map(c => c.trim())
    .filter(c => c.startsWith(name + '='));
  return values.length === 1 ? values[0].slice(name.length + 1) : '';
}

function cookie(name, value, ttl) {
  return name + '=' + value + '; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=' + ttl;
}

async function parseLogout(request) {
  if (request.headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') {
    throw new Error('Expected form');
  }
  let raw = '';
  request.setEncoding('utf8');
  for await (const chunk of request) {
    raw += chunk;
    if (raw.length > 32768) throw new Error('Form limit exceeded');
  }
  const body = new URLSearchParams(raw);
  if (body.size !== 1 || !body.has('logout_token')) throw new Error('Expected logout token');
  return body.get('logout_token');
}

export async function startWeb({issuer, clientId, clientSecret, redirectUri, ca, cert, key,
  acknowledge = async () => true}) {
  const target = new URL(redirectUri);
  if (!clientSecret || !['127.0.0.2','127.0.0.3'].includes(target.hostname) || !Number(target.port)) {
    throw new Error('Expected a registered loopback HTTPS product');
  }
  const client = await createClient({issuer, clientId, clientSecret, redirectUri, ca});
  const sessionName = '__Host-rp-' + clientId;
  const flowName = '__Host-flow-' + clientId;
  const flows = new Map(), sessions = new Map(), revoked = new Map();

  async function handle(req, res) {
    const reply = (status, data) => {
      res.writeHead(status, {'Content-Type':'application/json'});
      res.end(JSON.stringify(data));
    };
    const redirect = (location, cookies) => {
      res.writeHead(303, {Location:location, 'Set-Cookie':cookies});
      res.end();
    };
    if (req.headers.host !== target.host) return reply(400, {});
    for (const map of [flows, sessions, revoked]) {
      for (const [id, row] of map) if (row.until <= Date.now()) map.delete(id);
    }
    const sessionId = readCookie(req, sessionName);
    const session = sessions.get(sessionId);
    if (req.method === 'GET' && req.url === '/login') {
      if (flows.size >= 1024) return reply(503, {});
      const flow = random(), attempt = await client.start();
      flows.set(flow, {attempt, until:freshUntil(300)});
      return redirect(attempt.url, [cookie(flowName, flow, 300)]);
    }
    if (req.method === 'GET' && req.url.startsWith('/callback?')) {
      const flow = readCookie(req, flowName);
      const entry = flows.get(flow);
      if (!entry) return reply(403, {});
      flows.delete(flow);
      const {claims, accessToken} = await client.finish(entry.attempt, target.origin + req.url);
      const {sub, sid} = claims;
      const info = await client.userinfo(accessToken);
      const until = (claims.auth_time + 28800) * 1000;
      const ttl = Math.floor((until - Date.now()) / 1000);
      if (ttl <= 0 || info.sub !== sub || revoked.has(sid)) return reply(403, {});
      const id = random();
      sessions.delete(sessionId);
      sessions.set(id, {sub, sid, accessToken, until});
      return redirect('/', [cookie(flowName, '', 0), cookie(sessionName, id, ttl)]);
    }
    if (req.method === 'GET' && req.url === '/') {
      if (!session) return reply(401, {});
      // A stale or unreachable bearer cannot authorize a read. Keep local session
      // bookkeeping available for logout even after the access token expires.
      let info;
      try { info = await client.userinfo(session.accessToken); }
      catch { return reply(401, {}); }
      if (info.sub !== session.sub || session.until <= Date.now() ||
          sessions.get(sessionId) !== session) return reply(401, {});
      return reply(200, {sub:session.sub, sid:session.sid});
    }
    if (req.method === 'POST' && req.url === '/logout') {
      if (req.headers.origin !== target.origin) return reply(403, {});
      if (!session) return reply(401, {});
      sessions.delete(sessionId);
      res.setHeader('Set-Cookie', cookie(sessionName, '', 0));
      try {
        await client.revoke(session.accessToken);
        return reply(200, {revoked:true});
      } catch {
        return reply(200, {revoked:false});
      }
    }
    if (req.method === 'POST' && req.url === '/backchannel') {
      const claims = await client.verifyLogout(await parseLogout(req));
      const matches = [...sessions].filter(([, row]) => row.sid === claims.sid);
      if (matches.some(([, row]) => row.sub !== claims.sub)) return reply(403, {});
      if (!claims.duplicate) {
        // Also cover a logout racing the completion of a callback.
        revoked.set(claims.sid, {until:freshUntil(300)});
        for (const [id] of matches) sessions.delete(id);
      }
      return reply(await acknowledge(claims) ? 200 : 503, {});
    }
    reply(404, {});
  }

  const server = createServer({cert, key, requestTimeout:10000}, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    handle(req, res).catch(() => {
      if (res.headersSent) return res.destroy();
      res.writeHead(403).end();
    });
  });
  server.listen(Number(target.port), target.hostname);
  await once(server, 'listening');
  return {
    close:async () => {
      const done = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await done;
      flows.clear();
      sessions.clear();
      revoked.clear();
    }
  };
}
