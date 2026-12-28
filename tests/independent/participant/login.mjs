import {randomBytes} from 'node:crypto';

const lifetime = 300_000;
const random = () => randomBytes(32).toString('base64url');
const key = ({iss, sub, sid}) => JSON.stringify([iss, sub, sid]);
export function requireTrue(condition, code = 'denied') {
  if (!condition) throw Error(code);
}

// One instance per client. Both the HTTP handler and the offline driver
// use the same login, session lifetime and logout implementation.
export function sessions(client, {issuer, clientId, redirectUri}) {
  const pending = new Map(), active = new Map(), revoked = new Map();
  function sweep() {
    for (const map of [pending, active, revoked]) {
      for (const [id, entry] of map) if (entry.until <= Date.now()) map.delete(id);
    }
  }
  function current(session) {
    return session && session.until > Date.now() && active.get(session.id) === session;
  }
  async function begin() {
    sweep();
    requireTrue(pending.size < 256);
    const attempt = await client.start();
    const flow = random();
    pending.set(flow, {attempt, until: Date.now() + lifetime});
    return {flow, url: attempt.url};
  }
  async function finish(flow, callback) {
    const entry = pending.get(flow);
    pending.delete(flow);
    requireTrue(entry && entry.until > Date.now());
    const url = new URL(callback);
    requireTrue(url.origin + url.pathname === redirectUri &&
      url.searchParams.getAll('state').length === 1 &&
      url.searchParams.get('state') === entry.attempt.state);
    const {claims, accessToken} = await client.finish(entry.attempt, callback);
    requireTrue(claims.iss === issuer && claims.azp === clientId &&
      claims.nonce === entry.attempt.nonce && claims.acr === 'urn:psina:mfa');
    requireTrue((await client.userinfo(accessToken)).sub === claims.sub);
    const until = Math.min(claims.exp * 1000, Date.now() + lifetime);
    requireTrue(until > Date.now() && !revoked.has(key(claims)));
    const id = random();
    active.set(id, {id, claims, accessToken, until});
    return {session: id, expires_at: Math.floor(until / 1000)};
  }
  async function authenticate(id) {
    sweep();
    const session = active.get(id);
    requireTrue(current(session));
    const info = await client.userinfo(session.accessToken);
    requireTrue(current(session) && info.sub === session.claims.sub);
    return session;
  }
  async function backchannel(token) {
    const claims = await client.verifyLogout(token);
    const identity = key(claims);
    revoked.set(identity, {until: Date.now() + lifetime});
    for (const [id, session] of active) if (key(session.claims) === identity) active.delete(id);
  }
  async function logout(id) {
    const session = active.get(id);
    requireTrue(current(session));
    active.delete(id);
    await client.revoke(session.accessToken);
  }
  return {begin, finish, authenticate, current, backchannel, logout};
}
