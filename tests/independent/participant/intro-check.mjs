// Isolated stdio fixture only. Never imported by the HTTPS service.
import {createHash, createPublicKey, randomBytes, verify} from 'node:crypto';
import {serve} from './node_modules/@psina/extensions/conformance/stdio.mjs';
import {sessions, requireTrue} from './login.mjs';

const random = () => randomBytes(32).toString('base64url');
const sha = value => createHash('sha256').update(value).digest('base64url');
const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
const unsupported = {error: 'unsupported'};

// The public SDK client has a fixed HTTPS transport. Supply a test double
// for the client boundary with the runner's ephemeral issuer and public keys.
function fixture({issuer, client_id: clientId, jwks}) {
  const redirectUri = 'https://intro.example.test/callback';
  const codes = new Map(), tokens = new Map();
  function signed(jwt, typ) {
    const parts = jwt.split('.');
    requireTrue(parts.length === 3);
    const [header, payload, signature] = parts;
    const h = decode(header);
    requireTrue(h.typ === typ && h.alg === 'EdDSA');
    const jwk = jwks.keys.find(k => k.kid === h.kid && k.crv === 'Ed25519' && k.use === 'sig');
    const key = createPublicKey({key: jwk, format: 'jwk'});
    requireTrue(verify(null, Buffer.from(header + '.' + payload), key, Buffer.from(signature, 'base64url')));
    const c = decode(payload), now = Date.now() / 1000;
    requireTrue(c.iss === issuer && c.aud === clientId && c.sub && c.sid &&
      Number.isSafeInteger(c.exp) && c.iat <= now && c.exp > now);
    return c;
  }
  const client = {
    start() {
      const state = random(), nonce = random(), verifier = random();
      const query = new URLSearchParams({state, nonce, code_challenge: sha(verifier),
        code_challenge_method: 'S256'});
      return {state, nonce, verifier, url: issuer + '/oidc/authorize?' + query};
    },
    finish(attempt, callback) {
      const query = new URL(callback).searchParams;
      const code = query.get('code'), grant = codes.get(code);
      codes.delete(code);
      requireTrue(query.get('iss') === issuer && grant && grant.challenge === sha(attempt.verifier));
      const claims = signed(grant.jwt, 'JWT');
      requireTrue(claims.nbf <= Date.now() / 1000 && claims.amr.includes('pwd') && claims.amr.includes('otp'));
      const accessToken = random();
      tokens.set(accessToken, {sub: claims.sub});
      return {claims, accessToken};
    },
    userinfo: token => tokens.get(token),
    revoke: token => tokens.delete(token),
    verifyLogout(jwt) {
      const claims = signed(jwt, 'logout+jwt');
      requireTrue(claims.jti && claims.events?.['http://schemas.openid.net/event/backchannel-logout']);
      return claims;
    }
  };
  const service = sessions(client, {issuer, clientId, redirectUri});
  let browser, challenge;
  return async request => {
    switch (request.op) {
      case 'login.start': {
        browser = await service.begin();
        const query = new URL(browser.url).searchParams;
        challenge = query.get('code_challenge');
        return Object.fromEntries(query);
      }
      case 'login.finish': {
        const code = random();
        codes.set(code, {jwt: request.id_token, challenge});
        const callback = redirectUri + '?' + new URLSearchParams({code, state: request.state, iss: issuer});
        try { return await service.finish(browser.flow, callback); }
        finally { codes.delete(code); }
      }
      case 'login.me': {
        const {claims: {iss, sub}} = await service.authenticate(request.session);
        return {iss, sub};
      }
      case 'login.backchannel':
        await service.backchannel(request.logout_token);
        return {ended: true};
      case 'login.logout':
        await service.logout(request.session);
        return {ended: true};
      default: return unsupported;
    }
  };
}

let handle;
await serve(async request => {
  if (request.op === 'init') {
    handle = request.schema_major === 1 && request.profile === 'login' ? fixture(request) : undefined;
    return handle ? {ready: true} : unsupported;
  }
  if (!handle) return unsupported;
  try { return await handle(request); }
  catch { return {error: 'denied'}; }
});
