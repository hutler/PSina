// Run after cargo build --example lab-cert. No database or running PSina required.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { followProvider, startProviders } from '../external-lab.mjs';
import { send } from './https.mjs';

const random = () => randomBytes(32).toString('base64url');
const issuer = 'https://127.0.0.4:54321';

async function exercise({config, setUser}) {
  const {client_id, authorization_endpoint, token_endpoint, jwks_uri} = config;
  const redirect_uri = issuer + '/external/callback/' + config.id;
  const ca = readFileSync(config.ca_file);
  const secret = readFileSync(config.secret_file, 'utf8');
  if (process.platform !== 'win32') assert.equal(statSync(config.secret_file).mode & 0o777, 0o600);
  const discovery = (await send(config.issuer + '/.well-known/openid-configuration', ca)).json();
  for (const field of ['issuer','authorization_endpoint','token_endpoint','jwks_uri']) {
    assert.equal(discovery[field], config[field]);
  }
  assert.ok(discovery.code_challenge_methods_supported.includes('S256'));
  assert.ok(discovery.id_token_signing_alg_values_supported.includes('RS256'));
  assert.ok(discovery.token_endpoint_auth_methods_supported.includes('client_secret_basic'));
  assert.equal(discovery.authorization_response_iss_parameter_supported, true);
  const keys = (await send(jwks_uri, ca)).json();
  assert.ok(keys.keys.length === 1 && keys.keys[0].kty === 'RSA' && !('d' in keys.keys[0]));
  const jwks = createLocalJWKSet(keys);

  async function begin() {
    const verifier = random(), state = random(), nonce = random();
    const params = new URLSearchParams({
      client_id, redirect_uri, response_type:'code', scope:'openid', prompt:'login', max_age:'300', state, nonce,
      code_challenge_method:'S256', code_challenge:createHash('sha256').update(verifier).digest('base64url')
    });
    const next = await followProvider(config, authorization_endpoint + '?' + params, redirect_uri);
    const query = next.searchParams;
    assert.ok(query.get('state') === state && query.get('iss') === config.issuer && query.get('code'));
    return {verifier, nonce, code:query.get('code')};
  }

  function exchange({verifier, code}, password = secret, redirect = redirect_uri) {
    const body = new URLSearchParams({grant_type:'authorization_code', redirect_uri:redirect, code});
    if (verifier) body.set('code_verifier', verifier);
    const basic = Buffer.from(client_id + ':' + password).toString('base64');
    return send(token_endpoint, ca, {Authorization:'Basic ' + basic, 'Content-Type':'application/x-www-form-urlencoded'}, body);
  }

  for (const mfa of [true, false]) {
    const sub = mfa ? 'Case' : 'case';
    const email = mfa ? 'same@example.test' : 'next@example.test';
    const authTime = Math.floor(Date.now() / 1000) - (mfa ? 30 : 3600);
    setUser({sub, email, mfa, authTime});
    const attempt = await begin();
    const response = await exchange(attempt);
    assert.equal(response.status, 200, 'Valid code');
    const data = response.json();
    assert.ok(data.token_type === 'Bearer' && data.access_token && data.id_token);
    const {payload:p} = await jwtVerify(data.id_token, jwks, {
      issuer:config.issuer, audience:client_id, algorithms:['RS256']
    }).catch(() => { throw new Error('Provider signature or claims failed'); });
    assert.ok(p.nonce === attempt.nonce);
    assert.equal(p.sub, sub);
    assert.equal(p.email, email);
    assert.equal(p.auth_time, authTime);
    assert.equal(p.exp - p.iat, 300);
    assert.equal(p.acr, mfa ? 'urn:psina:mfa' : 'urn:psina:pwd');
    assert.deepEqual(p.amr, mfa ? ['pwd','otp'] : ['pwd']);
    assert.equal((await exchange(attempt)).status, 400, 'Replayed code');
  }
  assert.equal((await exchange({...await begin(), verifier:random()})).status, 400, 'Wrong verifier');
  assert.equal((await exchange({...await begin(), verifier:null})).status, 400, 'Missing verifier');
  assert.equal((await exchange(await begin(), secret, issuer + '/other')).status, 400, 'Wrong redirect');
  assert.equal((await exchange(await begin(), random())).status, 401, 'Wrong client secret');
}

test('two independent disposable HTTPS authorization servers', async t => {
  const root = mkdtempSync(join(tmpdir(), 'psina-idp-'));
  const cert = resolve(process.env.CARGO_TARGET_DIR || 'target', 'debug', 'examples',
    process.platform === 'win32' ? 'lab-cert.exe' : 'lab-cert');
  try {
    execFileSync(cert, [join(root, 'tls')], {windowsHide:true, stdio:'ignore'});
    const {alpha, beta, close} = await startProviders({issuer, root});
    try {
      assert.ok(alpha.config.issuer !== beta.config.issuer && alpha.config.client_id !== beta.config.client_id);
      await t.test('alpha / oidc-provider', () => exercise(alpha));
      await t.test('beta / oauth2-mock-server', () => exercise(beta));
    } finally { await close(); }
  } finally { rmSync(root, {recursive:true, force:true}); }
});
