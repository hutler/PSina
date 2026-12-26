// Disposable A04 issuers. The test process controls identities, never a request parameter.
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join, resolve } from 'node:path';
import { alphaHandler } from './providers/alpha.mjs';
import { betaHandler } from './providers/beta.mjs';
import { send } from './providers/https.mjs';

const random = () => randomBytes(32).toString('base64url');

// Follow only the issuer's own pages. Never send provider cookies to PSina.
// The caller receives the unvisited callback including its actual iss and state.
export async function followProvider(config, url, callback) {
  const cookies = new Map();
  const ca = readFileSync(config.ca_file);
  let next = new URL(url);
  if (next.origin + next.pathname !== config.authorization_endpoint) throw new Error('Unexpected authorization URL');
  for (let hop = 0; hop < 8; hop++) {
    if (next.origin !== config.issuer || next.protocol !== 'https:' || next.username || next.password || next.hash) {
      throw new Error('Unexpected provider origin');
    }
    const response = await send(next, ca, {Cookie:[...cookies.values()].join('; ')});
    if (![302,303].includes(response.status) || !response.headers.location) {
      throw new Error('Unexpected provider redirect status ' + response.status);
    }
    for (const line of response.headers['set-cookie'] ?? []) {
      const pair = line.split(';')[0];
      cookies.set(pair.split('=')[0], pair);
    }
    next = new URL(response.headers.location, next);
    if (next.href.startsWith(callback + '?') && !next.hash) return next;
  }
  throw new Error('Provider redirect limit reached');
}

async function start({issuer, root}, id, address, authorizationPath, factory) {
  const tls = resolve(root, 'tls');
  const server = createServer({
    cert:readFileSync(join(tls, 'cert.pem')), key:readFileSync(join(tls, 'key.pem')),
    requestTimeout:10000
  });
  const stop = async () => {
    if (!server.listening) return;
    const closed = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await closed;
  };
  server.listen(0, address);
  await once(server, 'listening');
  try {
    const host = address + ':' + server.address().port;
    const base = 'https://' + host;
    const config = Object.freeze({
      id, issuer:base, client_id:random(), algorithm:'RS256',
      authorization_endpoint:base + authorizationPath,
      token_endpoint:base + '/token', jwks_uri:base + '/jwks',
      ca_file:join(tls, 'ca.pem'), secret_file:resolve(root, id + '.secret')
    });
    const secret = random();
    writeFileSync(config.secret_file, secret, {flag:'wx', mode:0o600});
    let current;
    function setUser({sub, email = 'fixture@example.test', mfa = true, authTime}) {
      if (typeof sub !== 'string' || !sub || typeof email !== 'string' ||
          typeof mfa !== 'boolean' || (authTime !== undefined && !Number.isSafeInteger(authTime))) {
        throw new Error('Invalid synthetic identity');
      }
      current = {sub, email, authTime, amr:mfa ? ['pwd','otp'] : ['pwd'], acr:mfa ? 'urn:psina:mfa' : 'urn:psina:pwd'};
    }
    setUser({sub:'Person'});
    const user = () => ({...current, authTime:current.authTime ?? Math.floor(Date.now() / 1000)});
    const callback = issuer + '/external/callback/' + id;
    const handler = await factory({config, secret, callback, user});
    server.on('request', (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Referrer-Policy', 'no-referrer');
      if (req.headers.host !== host) return res.writeHead(400).end();
      Promise.resolve().then(() => handler(req, res)).catch(() => {
        if (res.headersSent) res.destroy();
        else res.writeHead(500).end();
      });
    });
    return {config, setUser, stop};
  } catch (error) {
    await stop();
    throw error;
  }
}

export async function startProviders(options) {
  const {issuer} = options;
  if (!/^https:\/\/127\.0\.0\.4:\d+$/.test(issuer) || issuer !== new URL(issuer).origin) {
    throw new Error('Expected the disposable PSina HTTPS origin');
  }
  const both = await Promise.allSettled([
    start(options, 'alpha', '127.0.0.2', '/auth', alphaHandler),
    start(options, 'beta', '127.0.0.3', '/authorize', betaHandler)
  ]);
  const close = async () => { await Promise.all(both.map(result => result.value?.stop())); };
  const failed = both.find(result => result.status === 'rejected');
  if (failed) {
    await close();
    throw failed.reason;
  }
  return {alpha:both[0].value, beta:both[1].value, close};
}
