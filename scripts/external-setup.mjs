// Disposable A04 installation. Exercise the console and owner flow before enabling each source.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { exchange, totp, withAccounts } from './account-lab.mjs';
import { followProvider, startProviders } from './external-lab.mjs';

const run = promisify(execFile);
const studio = 'tide';

async function post(client, action, body, headers) {
  const response = await client.post(action, body, headers);
  assert.equal(response.status, 200, action);
  return response.body;
}

export async function enroll(lab, owner, login) {
  const client = lab.client(login);
  const token = owner ? (await post(owner.client, 'invite', {login})).token : lab.bootstrap(studio, login);
  const ticket = {studio, login, token};
  const password = randomBytes(32).toString('base64url');
  const {seed, challenge} = await post(client, 'setup', ticket);
  const {codes} = await post(client, 'activate', {...ticket, challenge, password, code:totp(seed)});
  if (owner) await post(owner.client, 'confirm', {login});
  await post(client, 'login', {login, password, code:totp(seed, 1)});
  assert.ok(codes?.length === 10 && client.csrf && client.cookie);
  const result = await lab.db.migrator.query('SELECT principal_id FROM psina.local_accounts WHERE login=$1', [login]);
  assert.equal(result.rowCount, 1);
  return {login, password, codes, client, id:result.rows[0].principal_id, seed};
}

export async function begin(lab, c, p, purpose) {
  const {id, issuer} = p.config;
  const {state, url} = await post(c, 'external-start', {provider:id, purpose});
  const header = c.setCookie.find(line => line.startsWith('__Host-psina-flow='));
  assert.ok(header && header.includes('Secure') && header.includes('HttpOnly') && header.includes('SameSite=Lax'));
  const flow = header.split(';')[0];
  const callback = await followProvider(p.config, url, lab.base + '/external/callback/' + id);
  const query = callback.searchParams;
  assert.ok(query.get('state') === state && query.get('iss') === issuer && query.get('code'));
  return {state, url, flow, callback};
}

export async function provision(lab, owner, provider) {
  const {config} = provider;
  const path = join(lab.db.root, config.id + '.json');
  writeFileSync(path, JSON.stringify(config), {flag:'wx', mode:0o600});
  // The issuer's event loop has to keep running while the console validates Discovery.
  const check = await run(lab.service, ['external', lab.migration, 'check', path], {
    windowsHide:true, timeout:30000, encoding:'utf8'
  }).catch(() => { throw new Error('Discovery check failed for ' + config.id); });
  assert.equal(JSON.parse(check.stdout).applied, true);
  const c = owner.client;
  const args = ['enable', config.id];
  const enable = () => lab.command('external', ...args);
  await post(c, 'external-approve', {args});
  assert.throws(enable, 'Owner approval cannot replace a completed provider test');
  const {state, flow, callback} = await begin(lab, c, provider, 'test');
  const response = await exchange(callback, lab.ca, 'GET', {Cookie:flow});
  assert.equal(response.status, 303, 'Provider callback ' + config.id);
  assert.ok(response.headers.location === '/account?external=' + state, 'Provider exchange ' + config.id);
  const headers = {Cookie:flow + '; ' + c.cookie};
  const review = await post(c, 'external-review', {state}, headers);
  assert.ok(review.purpose === 'test' && review.provider === config.id && review.issuer === config.issuer &&
    review.subject === 'Person' && review.login === owner.login);
  assert.equal((await post(c, 'external-finish', {state, confirm:true}, headers)).ok, true);
  await post(c, 'external-approve', {args});
  assert.equal(enable().applied, true);
}

export async function withExternal(test) {
  return withAccounts(async lab => {
    const {alpha, beta, close} = await startProviders({issuer:lab.base, root:lab.db.root});
    try {
      const owner = await enroll(lab, null, 'owner');
      const person = await enroll(lab, owner, 'person');
      await provision(lab, owner, alpha);
      await provision(lab, owner, beta);
      const args = ['policy', '*', 'mfa', 'local,alpha,beta'];
      assert.throws(() => lab.command('external', ...args), 'Policy needs a matching owner approval');
      await post(owner.client, 'external-approve', {args});
      const policy = lab.command('external', ...args);
      assert.equal(policy.applied, true);
      return await test(Object.assign(lab, {owner, person, alpha, beta}));
    } finally { await close(); }
  }, {oidc:true, external:true, stablePorts:true});
}
