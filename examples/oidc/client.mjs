// PSina's narrow OIDC profile. Clients trust a configured issuer, never URLs from tokens.
import { createHash, randomBytes } from 'node:crypto';
import { request } from 'node:https';
import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';

const logoutEvent = 'http://schemas.openid.net/event/backchannel-logout';
const random = () => randomBytes(32).toString('base64url');
const seconds = () => Math.floor(Date.now() / 1000);
const identifier = s => typeof s === 'string' && /^[A-Za-z0-9_-]{1,256}$/.test(s);
const nonempty = s => typeof s === 'string' && s.length > 0 && s.length <= 255;
const opaque = s => typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s);
const has = (values, required) => Array.isArray(values) && values.includes(required);

function check(ok) {
  if (!ok) throw new Error('OIDC validation failed');
}

async function json(url, {ca, form, authorization, empty = false}) {
  const requestBody = form?.toString();
  const req = request(url, {
    agent:false, rejectUnauthorized:true, ca, method:form ? 'POST' : 'GET',
    signal:AbortSignal.timeout(10000),
    headers:{
      Accept:'application/json',
      ...(form && {'Content-Type':'application/x-www-form-urlencoded'}),
      ...(authorization && {Authorization:authorization})
    }
  });
  const result = await new Promise((resolve, reject) => {
    req.once('response', resolve);
    req.once('error', reject);
    req.end(requestBody);
  });
  try {
    if (empty) {
      check(result.statusCode === 200 || result.statusCode === 204);
      return;
    }
    check(result.statusCode === 200 && /^application\/(json|jwk-set\+json)(;|$)/i.test(result.headers['content-type']));
    const bytes = [];
    let size = 0;
    for await (const chunk of result) {
      size += chunk.length;
      check(size <= 65536);
      bytes.push(chunk);
    }
    return JSON.parse(Buffer.concat(bytes).toString('utf8'));
  } catch {
    // Don't include a body, a code or an authorization header in diagnostics.
    throw new Error('OIDC response rejected');
  } finally {
    result.destroy();
  }
}

async function publicKeys(jwks) {
  check(Array.isArray(jwks?.keys) && jwks.keys.length > 0 && jwks.keys.length <= 16);
  const keys = new Map();
  for (const jwk of jwks.keys) {
    check(jwk?.kty === 'OKP' && jwk.crv === 'Ed25519' && identifier(jwk.kid) && !keys.has(jwk.kid));
    check(Object.keys(jwk).every(k => ['kty','kid','use','crv','x','alg','key_ops'].includes(k)));
    check((jwk.use === undefined || jwk.use === 'sig') && (jwk.alg === undefined || jwk.alg === 'EdDSA'));
    check(jwk.key_ops === undefined || (has(jwk.key_ops, 'verify') && jwk.key_ops.length === 1));
    check(opaque(jwk.x));
    const bytes = Buffer.from(jwk.x, 'base64url');
    check(bytes.toString('base64url') === jwk.x && createHash('sha256').update(bytes).digest('hex') === jwk.kid);
    keys.set(jwk.kid, await importJWK(jwk, 'EdDSA'));
  }
  return keys;
}

// The optional transport is only used for offline fixtures. Applications use verified HTTPS.
export async function createClient({issuer, clientId, clientSecret, redirectUri, ca}, transport = json) {
  const provider = new URL(issuer);
  check(provider.protocol === 'https:' && provider.origin === issuer && identifier(clientId));
  const redirect = new URL(redirectUri);
  const native = clientSecret === undefined;
  check(redirectUri === redirect.origin + '/callback');
  if (native) {
    check(redirect.protocol === 'http:' && redirect.hostname === '127.0.0.1' && Number(redirect.port) > 0);
  } else {
    check(redirect.protocol === 'https:' && opaque(clientSecret));
  }
  const metadata = await transport(issuer + '/.well-known/openid-configuration', {ca});
  check(metadata?.issuer === issuer);
  for (const [field, path] of Object.entries({
    authorization_endpoint:'authorize', token_endpoint:'token', jwks_uri:'jwks', userinfo_endpoint:'userinfo',
    revocation_endpoint:'revoke'
  })) check(metadata[field] === issuer + '/oidc/' + path);
  check(has(metadata.response_types_supported, 'code') &&
    has(metadata.grant_types_supported, 'authorization_code') &&
    has(metadata.response_modes_supported, 'query') &&
    has(metadata.scopes_supported, 'openid') &&
    has(metadata.acr_values_supported, 'urn:psina:mfa') &&
    metadata.authorization_response_iss_parameter_supported === true &&
    (native || (metadata.backchannel_logout_supported === true && metadata.backchannel_logout_session_supported === true)) &&
    has(metadata.subject_types_supported, 'public') &&
    has(metadata.id_token_signing_alg_values_supported, 'EdDSA') &&
    has(metadata.code_challenge_methods_supported, 'S256') &&
    has(metadata.token_endpoint_auth_methods_supported, native ? 'none' : 'client_secret_basic'));

  // Fail at discovery if the published key set cannot be used. Do not retain it:
  // every verification reads a fresh set, including when a previously seen kid is removed.
  const readKeys = async () => publicKeys(await transport(metadata.jwks_uri, {ca}));
  await readKeys();
  const authorization = native ? undefined :
    'Basic ' + Buffer.from(clientId + ':' + clientSecret).toString('base64');
  const attempts = new WeakMap();
  const seen = new Map();

  async function verify(jwt, typ) {
    check(typeof jwt === 'string' && jwt.length <= 16384);
    const header = decodeProtectedHeader(jwt);
    check(header.typ === typ && header.alg === 'EdDSA' && identifier(header.kid));
    check(Object.keys(header).every(k => ['alg','typ','kid'].includes(k)));
    const key = (await readKeys()).get(header.kid);
    check(key);
    // jose validation errors may contain the decoded claims. Keep them out
    // of caller diagnostics even when a rejected JWT was correctly signed.
    const {payload:p} = await jwtVerify(jwt, key, {
      issuer, audience:clientId, algorithms:['EdDSA'], typ,
      requiredClaims:['iss','aud','iat','exp','sub','sid']
    }).catch(() => { throw new Error('OIDC validation failed'); });
    check(p.aud === clientId || (has(p.aud, clientId) && p.aud.length === 1));
    check(nonempty(p.sub) && nonempty(p.sid));
    check(Number.isSafeInteger(p.iat) && Number.isSafeInteger(p.exp) &&
      p.iat <= seconds() && p.exp > p.iat && p.exp - p.iat <= 300);
    if (p.nbf !== undefined) check(Number.isSafeInteger(p.nbf) && p.nbf < p.exp);
    if (p.azp !== undefined) check(p.azp === clientId);
    return p;
  }

  async function verifyId(jwt, nonce) {
    const p = await verify(jwt, 'JWT');
    check(opaque(nonce) && p.nonce === nonce && p.azp === clientId && p.nbf !== undefined);
    check(!('events' in p) && p.acr === 'urn:psina:mfa' && Array.isArray(p.amr) && p.amr.length === 2);
    const local = has(p.amr, 'pwd') && (has(p.amr, 'otp') || has(p.amr, 'recovery'));
    const federated = p.amr[0] === 'federated' && p.amr[1] === 'mfa';
    check(local || federated);
    check(Number.isSafeInteger(p.auth_time) && p.auth_time <= p.iat && p.auth_time > seconds() - 28800);
    return p;
  }

  async function verifyLogout(jwt) {
    const p = await verify(jwt, 'logout+jwt');
    check(!('nonce' in p) && nonempty(p.jti));
    const event = p.events?.[logoutEvent];
    check(event && typeof event === 'object' && !Array.isArray(event) &&
      Object.keys(event).length === 0 && Object.keys(p.events).length === 1);
    const now = seconds();
    // A retry can carry a fresh signature and timestamps. Retain the binding
    // for the whole product session window, independently of JWT expiry.
    for (const [id, entry] of seen) if (entry.until <= now) seen.delete(id);
    const previous = seen.get(p.jti);
    if (previous) {
      check(previous.sub === p.sub && previous.sid === p.sid);
      previous.until = now + 28800;
      return {...p, duplicate:true};
    }
    seen.set(p.jti, {sub:p.sub, sid:p.sid, until:now + 28800});
    return {...p, duplicate:false};
  }

  async function start() {
    const state = random(), nonce = random(), verifier = random();
    const params = new URLSearchParams({
      client_id:clientId, redirect_uri:redirectUri, response_type:'code', scope:'openid', state, nonce,
      code_challenge_method:'S256', code_challenge:createHash('sha256').update(verifier).digest('base64url')
    });
    const attempt = Object.freeze({url:metadata.authorization_endpoint + '?' + params, state, nonce, verifier});
    attempts.set(attempt, seconds() + 300);
    return attempt;
  }

  async function finish(attempt, callbackUrl) {
    const until = attempts.get(attempt);
    check(until > seconds());
    const href = String(callbackUrl);
    check(href.startsWith(redirectUri + '?') && !href.includes('#'));
    const params = new URL(href).searchParams;
    const code = params.get('code');
    check(params.size === 3 && params.get('iss') === issuer &&
      params.get('state') === attempt.state && opaque(code));
    // Consume this exact local attempt before the first asynchronous operation.
    attempts.delete(attempt);
    const form = new URLSearchParams({
      grant_type:'authorization_code', redirect_uri:redirectUri, code, code_verifier:attempt.verifier
    });
    if (native) form.set('client_id', clientId);
    const data = await transport(metadata.token_endpoint, {ca, form, authorization});
    check(data?.token_type === 'Bearer' && opaque(data.access_token));
    check(data.scope === 'openid');
    check(Number.isSafeInteger(data.expires_in) && data.expires_in > 0 && data.expires_in <= 300);
    const claims = await verifyId(data.id_token, attempt.nonce);
    return {claims, accessToken:data.access_token, idToken:data.id_token};
  }

  async function userinfo(accessToken) {
    check(opaque(accessToken));
    const result = await transport(metadata.userinfo_endpoint, {ca, authorization:'Bearer ' + accessToken});
    check(nonempty(result?.sub));
    return result;
  }

  async function revoke(accessToken) {
    check(!native && opaque(accessToken));
    const form = new URLSearchParams({token:accessToken});
    await transport(metadata.revocation_endpoint, {ca, form, authorization, empty:true});
  }

  return {start, finish, verifyId, verifyLogout, userinfo, revoke};
}
