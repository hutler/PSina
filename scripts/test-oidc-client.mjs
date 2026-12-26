// Independent, offline RP checks. Only the native application's loopback listener uses a socket.
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createClient } from '../examples/oidc/client.mjs';
import { nativeLogin } from '../examples/oidc/native.mjs';

const random = () => randomBytes(32).toString('base64url');
const seconds = () => Math.floor(Date.now() / 1000);
const issuer = 'https://accounts.example.test';
const event = 'http://schemas.openid.net/event/backchannel-logout';

async function signer() {
  const {publicKey, privateKey} = await generateKeyPair('EdDSA', {crv:'Ed25519'});
  const jwk = await exportJWK(publicKey);
  const kid = createHash('sha256').update(Buffer.from(jwk.x, 'base64url')).digest('hex');
  return {
    key:{...jwk, kid, alg:'EdDSA', use:'sig'},
    sign:(payload, extra = {}) => new SignJWT(payload)
      .setProtectedHeader({kid, typ:'JWT', alg:'EdDSA', ...extra}).sign(privateKey)
  };
}

async function fixture() {
  const {key, sign} = await signer();
  const clientId = random(), clientSecret = random(), code = random(), accessToken = random();
  const redirectUri = 'https://rp.example.test/callback';
  const config = {issuer, clientId, clientSecret, redirectUri};
  const metadata = {
    issuer, authorization_endpoint:issuer + '/oidc/authorize', token_endpoint:issuer + '/oidc/token',
    userinfo_endpoint:issuer + '/oidc/userinfo', jwks_uri:issuer + '/oidc/jwks',
    revocation_endpoint:issuer + '/oidc/revoke', response_types_supported:['code'],
    subject_types_supported:['public'], id_token_signing_alg_values_supported:['EdDSA'],
    grant_types_supported:['authorization_code'], response_modes_supported:['query'],
    scopes_supported:['openid'], acr_values_supported:['urn:psina:mfa'],
    code_challenge_methods_supported:['S256'], token_endpoint_auth_methods_supported:['none','client_secret_basic'],
    authorization_response_iss_parameter_supported:true, backchannel_logout_supported:true,
    backchannel_logout_session_supported:true
  };
  const iat = seconds() - 2;
  const common = {iss:issuer, aud:clientId, iat, exp:iat + 300, sub:'fixture-user', sid:randomUUID()};
  const id = {...common, azp:clientId, nbf:iat, nonce:random(), auth_time:iat, amr:['pwd','otp'], acr:'urn:psina:mfa'};
  const logout = {...common, jti:randomUUID(), events:{[event]:{}}};
  const f = {
    config, metadata, sign, key, keys:[key], id, logout, accessToken, code,
    user:{sub:common.sub}, token:{access_token:accessToken, token_type:'Bearer', expires_in:300, scope:'openid'},
    calls:[], basic:'Basic ' + Buffer.from(clientId + ':' + clientSecret).toString('base64'),
    callback:({state}, extra = {}) => redirectUri + '?' + new URLSearchParams({iss:issuer, state, code, ...extra})
  };
  f.transport = async (url, options) => {
    f.calls.push({url, ...options});
    switch (url) {
      case issuer + '/.well-known/openid-configuration': return {...metadata};
      case issuer + '/oidc/jwks': return {keys:f.keys};
      case issuer + '/oidc/token': return {id_token:await sign(id), ...f.token};
      case issuer + '/oidc/userinfo': return f.user;
      case issuer + '/oidc/revoke': return;
      default: throw new Error('Unregistered endpoint');
    }
  };
  f.client = () => createClient(config, f.transport);
  return f;
}

test('discovery pins issuer, all endpoint URLs, profile, client authentication and public JWKS', async () => {
  const f = await fixture();
  for (const [field, original] of Object.entries(f.metadata)) {
    f.metadata[field] = Array.isArray(original) ? [] :
      typeof original === 'boolean' ? false : original + '/unexpected';
    await assert.rejects(f.client, /OIDC validation failed/, field);
    f.metadata[field] = original;
  }
  assert.ok(f.calls.every(c => c.url === issuer + '/.well-known/openid-configuration'));
  for (const keys of [
    [], [f.key, f.key], [{...f.key, d:random()}], [{...f.key, kid:'wrong'}],
    [{...f.key, alg:'RS256'}], [{...f.key, use:'enc'}], [{...f.key, key_ops:['sign']}],
    [{...f.key, x:random()}], [{...f.key, crv:'X25519'}]
  ]) {
    f.keys = keys;
    await assert.rejects(f.client);
  }
  f.keys = [f.key];
  for (const extra of [
    {issuer:'http://accounts.example.test'}, {issuer:issuer + '/'},
    {clientSecret:undefined}, {clientSecret:''}, {redirectUri:'http://rp.example.test/callback'},
    {clientSecret:undefined, redirectUri:'http://localhost:5000/callback'},
    {clientSecret:undefined, redirectUri:'http://127.0.0.1/callback'}
  ]) await assert.rejects(createClient({...f.config, ...extra}, f.transport));
});

test('one local attempt, PKCE S256, registered callback, Basic and opaque access only', async () => {
  const f = await fixture();
  const c = await f.client(), a = await c.start(), b = await c.start();
  const auth = new URL(a.url), params = auth.searchParams;
  assert.ok(auth.origin + auth.pathname === f.metadata.authorization_endpoint);
  assert.ok(params.size === 8 && params.get('client_id') === f.config.clientId &&
    params.get('redirect_uri') === f.config.redirectUri && params.get('scope') === 'openid' &&
    params.get('response_type') === 'code' && params.get('code_challenge_method') === 'S256');
  assert.ok(params.get('nonce') === a.nonce && params.get('state') === a.state);
  assert.ok(params.get('code_challenge') === createHash('sha256').update(a.verifier).digest('base64url'));
  const values = [a.nonce, a.verifier, a.state, b.nonce, b.verifier, b.state];
  assert.ok(new Set(values).size === 6 && values.every(v => /^[A-Za-z0-9_-]{43}$/.test(v)));
  assert.ok(!a.url.includes(f.config.clientSecret) && !a.url.includes(a.verifier));
  await assert.rejects(c.finish({...a}, f.callback(a)));
  await assert.rejects(c.finish(b, f.callback(a)));
  for (const url of [
    f.callback(a, {iss:'wrong'}), f.callback(a, {code:'x'}), f.callback(a) + '&state=' + a.state,
    f.callback(a).replace('/callback?', '/other?'), f.callback(a) + '#fragment',
    f.callback(a).replace('rp.example.test', 'other.example.test')
  ]) await assert.rejects(c.finish(a, url));
  assert.ok(!f.calls.some(c => c.form));
  f.id.nonce = a.nonce;
  const [first, second] = await Promise.allSettled([c.finish(a, f.callback(a)), c.finish(a, f.callback(a))]);
  assert.ok(first.status === 'fulfilled' && second.status === 'rejected');
  const {idToken, accessToken, claims} = first.value;
  assert.ok(claims.sub === f.id.sub && accessToken === f.accessToken);
  const exchange = f.calls.filter(c => c.url === f.metadata.token_endpoint);
  assert.equal(exchange.length, 1);
  const {form, authorization} = exchange[0];
  assert.ok(authorization === f.basic && form.size === 4 && form.get('code') === f.code &&
    form.get('code_verifier') === a.verifier && form.get('grant_type') === 'authorization_code' &&
    form.get('redirect_uri') === f.config.redirectUri);
  await assert.rejects(c.userinfo(idToken));
  await assert.rejects(c.revoke(idToken));
  await assert.rejects(c.verifyId(accessToken, a.nonce));
  assert.ok((await c.userinfo(accessToken)).sub === claims.sub);
  assert.ok(f.calls.at(-1).authorization === 'Bearer ' + f.accessToken);
  await c.revoke(accessToken);
  const revoke = f.calls.at(-1);
  assert.ok(revoke.url === f.metadata.revocation_endpoint && revoke.authorization === f.basic &&
    revoke.form.size === 1 && revoke.form.get('token') === accessToken);
});

test('token exchange binds the nonce and rejects a different access profile', async () => {
  const f = await fixture(), c = await f.client();
  const original = f.token;
  for (const change of [
    {}, {token_type:'Basic'}, {access_token:'not.an.access-token'}, {expires_in:301},
    {expires_in:0}, {scope:'openid admin'}, {scope:undefined}, {id_token:undefined}
  ]) {
    const a = await c.start();
    if (Object.keys(change).length) f.id.nonce = a.nonce;
    f.token = {...original, ...change};
    await assert.rejects(c.finish(a, f.callback(a)));
    await assert.rejects(c.finish(a, f.callback(a)));
  }
});

test('ID signature, type, issuer, audience, required claims, timestamps and MFA', async () => {
  const f = await fixture(), c = await f.client();
  const check = async (change, header) => c.verifyId(await f.sign({...f.id, ...change}, header), f.id.nonce);
  await check({});
  await check({aud:[f.config.clientId], amr:['pwd','recovery']});
  await check({acr:'urn:psina:mfa', amr:['federated','mfa']});
  for (const field of Object.keys(f.id)) await assert.rejects(check({[field]:undefined}), field);
  const now = seconds();
  for (const change of [
    {iss:issuer + '/'}, {aud:'another'}, {aud:[f.config.clientId, 'another']}, {azp:'another'},
    {sub:''}, {sid:[]}, {nonce:random()}, {amr:['pwd']}, {amr:['otp']}, {amr:['pwd','sms']},
    {amr:['federated']}, {amr:['mfa']}, {amr:['mfa','federated']}, {amr:['federated','otp']},
    {amr:['pwd','mfa']}, {amr:['federated','mfa','pwd']}, {amr:['federated','mfa'], acr:'low'},
    {acr:'low'}, {auth_time:now - 28801}, {auth_time:now + 5}, {nbf:now + 30},
    {iat:now + 30}, {iat:now - 400, exp:now - 100, nbf:now - 400, auth_time:now - 400},
    {exp:f.id.iat + 301}, {iat:f.id.iat + 0.1}, {events:f.logout.events}
  ]) await assert.rejects(check(change));
  for (const header of [{typ:'logout+jwt'}, {kid:'unpublished'}, {jku:issuer + '/untrusted'}]) {
    await assert.rejects(check({}, header));
  }
  const other = await signer();
  await assert.rejects(c.verifyId(await other.sign(f.id, {kid:f.key.kid}), f.id.nonce));
  await assert.rejects(check({aud:'another'}), err => !('payload' in err) && !err.message.includes(f.id.nonce));
  await assert.rejects(c.verifyLogout(await f.sign(f.id)));
});

test('each verification sees staged keys, overlap, retirement and JWKS outage', async () => {
  const f = await fixture(), c = await f.client(), next = await signer();
  const oldJwt = await f.sign(f.id), newJwt = await next.sign(f.id);
  await c.verifyId(oldJwt, f.id.nonce);
  await assert.rejects(c.verifyId(newJwt, f.id.nonce));
  f.keys.push(next.key);
  await c.verifyId(oldJwt, f.id.nonce);
  await c.verifyId(newJwt, f.id.nonce);
  f.keys = [next.key];
  await assert.rejects(c.verifyId(oldJwt, f.id.nonce));
  await c.verifyId(newJwt, f.id.nonce);
  f.keys = [];
  await assert.rejects(c.verifyId(newJwt, f.id.nonce));
});

test('back-channel retries bind jti to sub and sid even after re-signing with a different key', async () => {
  const f = await fixture(), c = await f.client();
  const check = async (change = {}, typ = 'logout+jwt') => c.verifyLogout(await f.sign({...f.logout, ...change}, {typ}));
  for (const field of Object.keys(f.logout)) await assert.rejects(check({[field]:undefined}), field);
  for (const change of [
    {nonce:random()}, {events:{}}, {events:{[event]:[]}}, {events:{[event]:{bad:true}}},
    {aud:'other'}, {iss:'other'}, {jti:''}, {exp:f.logout.iat + 301}
  ]) await assert.rejects(check(change));
  await assert.rejects(check({}, 'JWT'));
  assert.equal((await check()).duplicate, false);
  assert.equal((await check()).duplicate, true);
  await assert.rejects(check({sid:randomUUID()}));
  await assert.rejects(check({sub:'other'}));
  const next = await signer();
  f.keys = [next.key];
  const retry = {...f.logout, iat:f.logout.iat + 1, exp:f.logout.exp + 1};
  const jwt = await next.sign(retry, {typ:'logout+jwt'});
  assert.equal((await c.verifyLogout(jwt)).duplicate, true);
  await assert.rejects(check());
});

test('native CLI uses a real ephemeral loopback listener, public PKCE and matched UserInfo', async () => {
  for (const match of [true, false]) {
    const f = await fixture();
    f.metadata.token_endpoint_auth_methods_supported = ['none'];
    if (!match) f.user.sub = 'another';
    let browser, auth;
    const openBrowser = url => {
      browser = (async () => {
        auth = new URL(url).searchParams;
        const redirect = auth.get('redirect_uri');
        assert.ok(/^http:\/\/127\.0\.0\.1:\d+\/callback$/.test(redirect));
        f.id.nonce = auth.get('nonce');
        const callback = state => redirect + '?' + new URLSearchParams({code:f.code, iss:issuer, state});
        const wrong = await fetch(callback(random()));
        assert.equal(wrong.status, 400);
        const response = await fetch(callback(auth.get('state')));
        const page = await response.text();
        assert.equal(response.status, match ? 200 : 400);
        assert.ok(!page.includes(f.accessToken) && !page.includes(f.code));
      })();
      return browser;
    };
    const result = nativeLogin({issuer, clientId:f.config.clientId, openBrowser}, f.transport);
    if (match) assert.ok((await result).claims.sub === f.id.sub);
    else await assert.rejects(result, /Native sign-in failed/);
    await browser;
    const exchange = f.calls.find(c => c.url === f.metadata.token_endpoint);
    assert.ok(!exchange.authorization && exchange.form.size === 5 &&
      exchange.form.get('client_id') === f.config.clientId &&
      exchange.form.get('redirect_uri') === auth.get('redirect_uri') &&
      createHash('sha256').update(exchange.form.get('code_verifier')).digest('base64url') === auth.get('code_challenge'));
  }
});
