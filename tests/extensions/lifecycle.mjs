// T175/T176. Real browser-session API, CLI loopback, OIDC token exchange and mTLS.
// Only the two product endpoints are synthetic. Session material stays inside the lab.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { createClient } from '../../examples/oidc/client.mjs';
import { access } from '../../scripts/access-lab.mjs';
import { exchange, withAccounts } from '../../scripts/account-lab.mjs';
import { api } from '../../scripts/api-lab.mjs';
import { enroll } from '../../scripts/external-setup.mjs';
import { peer } from '../../scripts/mtls.mjs';
import { install037 } from './baseline.mjs';
import { publisher } from './signature.mjs';
import { withProbe } from './trust.mjs';

const project = 'tide';
const local_id = '42';
const article = { object_type: 'article', object_id: 'readme', operation: 'article.read' };
const key = () => ({ idempotency_key: randomUUID() });
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
let stage = 'setup';
function operation(installation, command) {
  return 'extensions/installations/' + installation + '/' + command;
}

// Run the installed CLI's normal authorization-code flow. Follow just its own
// loopback URI, with no redirect following and no session cookie at the listener.
async function cliSession(lab, actor) {
  const { client_id } = lab.command('oidc-client', 'cli', 'http://127.0.0.1/callback');
  const profile = join(lab.db.root, actor.login + '.json');
  const handoff = profile + '.url';
  writeFileSync(profile, JSON.stringify({ issuer: lab.base, client_id, ca_file: lab.caFile }),
    { flag: 'wx', mode: 0o600 });
  const child = spawn(lab.service, ['login', '--profile', profile, '--browser-file', handoff],
    { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
  const ready = Promise.withResolvers();
  let errors = '';
  child.stderr.setEncoding('utf8').on('data', line => {
    errors += line;
    if (errors.includes('psina: open_browser')) ready.resolve(true);
  });
  const done = new Promise(resolve => {
    child.once('error', () => ready.resolve(false));
    child.once('close', code => { ready.resolve(false); resolve(code); });
  });
  const timer = setTimeout(() => child.kill(), 30000);
  try {
    assert.ok(await ready.promise);
    const start = new URL(readFileSync(handoff, 'utf8'));
    assert.equal(start.origin, lab.base);
    assert.equal(start.pathname, '/oidc/authorize');
    const uri = start.searchParams.get('redirect_uri');
    assert.match(uri, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
    const response = await exchange(start, lab.ca, 'GET', { Cookie: actor.client.cookie });
    assert.ok([302, 303].includes(response.status) && response.headers.location?.startsWith(uri + '?'));
    const end = await fetch(response.headers.location, { redirect: 'error', signal: AbortSignal.timeout(10000) });
    await end.text();
    assert.equal(end.status, 200);
    assert.equal(await done, 0);
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null) child.kill();
    await done;
  }
  return (command, installation, body, expected = 0) => {
    const args = ['extension', '--profile', profile, command];
    if (installation) args.push(installation);
    const result = spawnSync(lab.service, args, { windowsHide: true, timeout: 20000, encoding: 'utf8',
      input: body ? JSON.stringify(body) : '' });
    assert.equal(result.status, expected, 'CLI ' + command);
    assert.ok(!/password|Bearer |private.key|access_token|id_token|client_secret|__Host-/i.test(result.stdout + result.stderr));
    const reply = JSON.parse(result.stdout);
    assert.equal(reply.schema_version, 1);
    assert.equal(reply.state, { 0: 'ok', 2: 'invalid', 4: 'denied', 5: 'conflict', 7: 'pending' }[expected]);
    return reply;
  };
}

async function setup(lab, ticket) {
  const owner = await enroll(ticket ? { ...lab, bootstrap: () => ticket } : lab, null, 'owner');
  const product = await enroll(lab, owner, 'product');
  const artist = await enroll(lab, owner, 'artist');
  const north = await enroll(lab, owner, 'north');
  async function change(sql, args) {
    const res = await lab.db.app.query('SELECT psina.' + sql + ' AS ok', args);
    assert.equal(res.rows[0].ok, true, sql);
  }
  await change("create_project($1,'tide','Tide')", [owner.id]);
  await change("create_team($1,'tide','env','Environment')", [owner.id]);
  await change("add_team_member($1,'env',$2,clock_timestamp()+interval '2 days')", [owner.id, artist.id]);
  await change("create_project($1,'north','North')", [owner.id]);
  await change("change_project_owner($1,'north',$2,'transfer',1)", [owner.id, north.id]);
  const admin = api(lab, product);
  const lead = api(lab, owner);
  lab.command('extension-admin', product.id, 'enable');
  const cli = await cliSession(lab, product);
  const author = publisher(lab);
  author.pin();
  for (const name of ['wiki', 'login']) {
    const bytes = readFileSync('schemas/extensions/' + name + '.json');
    const digest = author.stage(author.envelope(bytes));
    assert.equal(digest, sha(bytes));
    const body = { digest, ...key() };
    await api(lab, north)('extensions/types', body, 403);
    if (name === 'wiki') await admin('extensions/types', body);
    else cli('types', null, body);
  }
  return { lab, owner, product, artist, north, admin, lead, cli };
}

function ack(plan) {
  const { event_id, sequence, generation } = plan;
  return { event_id, sequence, generation, results: plan.pending.map(({ action, request_id, version }) => {
    assert.ok(action === 'apply' || action === 'revoke');
    return { request_id, version, outcome: action === 'apply' ? 'confirmed' : 'revoked' };
  }) };
}

async function oidc(ctx, probe, pair) {
  const { lab } = ctx;
  const redirectUri = probe.config.redirect_uri;
  const rp = await createClient({ issuer: lab.base, clientId: pair.client_id, clientSecret: pair.client_secret,
    redirectUri, ca: lab.ca });
  async function login(person = ctx.artist) {
    const start = await rp.start();
    const response = await exchange(start.url, lab.ca, 'GET', { Cookie: person.client.cookie });
    assert.ok([302, 303].includes(response.status) && response.headers.location?.startsWith(redirectUri + '?'));
    const result = await rp.finish(start, response.headers.location);
    assert.equal(result.claims.sub, person.id);
    assert.equal((await rp.userinfo(result.accessToken)).sub, person.id);
    return result.accessToken;
  }
  async function denied(person, status = 400) {
    const start = await rp.start();
    const response = await exchange(start.url, lab.ca, 'GET', { Cookie: person.client.cookie });
    assert.equal(response.status, status);
    assert.ok(!response.headers.location);
  }
  return { login, denied, rp };
}

async function connect(ctx, probe, installation, channel) {
  const { lab, admin, lead, product, cli } = ctx;
  const pair = await probe.prepare();
  const client = await oidc(ctx, probe, pair);
  const permissions = channel ? [article.operation] : [];
  const targets = channel ? [
    { ...article, local_role: 'reader' },
    { ...article, object_id: 'unsupported', local_role: null },
  ] : [];
  const body = { installation, project, owner: product.id, local_project: 'p0', targets, audience: 'team', ...key() };
  const path = command => operation(installation, command);
  let current = channel;
  const wire = async (action, data = {}, status = 200, sender = current) => {
    const reply = await sender.post(installation, { schema_version: 1, action, ...data });
    assert.equal(reply.status, status, installation + ' / ' + action);
    if (status === 403) assert.deepEqual(reply.body, { error: 'denied' });
    return reply.body;
  };
  async function sync() {
    for (let i = 0; i < 6; i++) {
      const plan = await wire('snapshot');
      assert.equal(plan.installation, installation);
      if (plan.event_id === null) {
        assert.equal(plan.pending.length, 0);
        return plan;
      }
      assert.equal((await wire('ack', ack(plan))).ok, true);
    }
    throw Error('Receipt convergence timeout');
  }
  async function status(state, version) {
    const { data } = await admin(path('status'), {});
    assert.equal(data.state, state);
    assert.equal(data.version, version);
    assert.equal(typeof data.waiting, 'boolean');
    return data;
  }
  async function transition(state, expected_version) {
    const proposed = { expected_version, state, audience: 'team', permissions };
    const plan = await admin(path('plan'), proposed);
    const { plan_digest } = plan.data;
    assert.match(plan_digest, /^[0-9a-f]{64}$/);
    const apply = { ...proposed, plan_digest, ...key() };
    if (state === 'active') {
      const badDigest = await admin(path('apply'), { ...apply, plan_digest: '0'.repeat(64), ...key() }, 409);
      assert.equal(badDigest.reason, 'stale_version');
      const pending = await admin(path('apply'), apply, 202);
      assert.equal(pending.state, 'pending');
      const retry = cli('apply', installation, apply, 7);
      assert.equal(retry.request_id, pending.request_id);
      assert.deepEqual(retry.data, pending.data);
      const mismatch = await admin(path('apply'), { ...apply, audience: 'leads' }, 409);
      assert.equal(mismatch.reason, 'idempotency_mismatch');
      await admin(path('apply'), { ...apply, ...key() }, 403);
      await api(lab, ctx.north)(path('apply'), { ...apply, ...key() }, 403);
      await lead(path('apply'), { ...apply, ...key() });
      const stale = await admin(path('apply'), { ...apply, ...key() }, 409);
      assert.equal(stale.reason, 'stale_version');
      const { rows } = await lab.db.migrator.query(`
        SELECT h.actor_id FROM psina.extension_history h JOIN psina.extension_receipts r USING(request_id)
        JOIN psina.extension_outbox o USING(request_id)
        WHERE h.request_id=$1 AND h.actor_id=r.actor_id AND r.idempotency_key=$2`,
        [pending.request_id, apply.idempotency_key]);
      assert.deepEqual(rows, [{ actor_id: product.id }]);
    } else if (state === 'verified') {
      assert.equal(cli('plan', installation, proposed).data.plan_digest, plan_digest);
      cli('apply', installation, apply);
    } else {
      await admin(path('apply'), apply);
    }
    return status(state, expected_version + 1);
  }
  async function rotate(next) {
    const previous = current;
    await lab.db.migrator.query('SELECT psina.rotate_adapter($1,$2,$3)',
      [installation, previous.fingerprint, next.fingerprint]);
    current = next;
    await wire('probe', {}, 403, previous);
    await wire('snapshot', {}, 403);
    assert.equal((await wire('probe')).ok, true);
    await sync();
  }
  stage = installation + '/registration';
  await api(lab, ctx.north)('extensions/installations', body, 403);
  await admin('extensions/installations', { ...body, unexpected: true }, 400);
  if (channel) {
    await admin('extensions/installations', { ...body, targets: [{ ...targets[0], operation: 'article.edit' }] }, 400);
    const created = await admin('extensions/installations', body);
    assert.equal((await admin('extensions/installations', body)).request_id, created.request_id);
  } else cli('installations', null, body);
  await status('draft', 1);
  await client.denied(ctx.artist);
  if (channel) {
    await wire('probe', {}, 403, peer(lab, 'd'));
    await admin(path('plan'), { state: 'verified', expected_version: 1, audience: 'team', permissions }, 403);
    assert.equal((await wire('probe')).ok, true);
  }
  stage = installation + '/verified';
  await transition('verified', 1);
  await client.denied(ctx.artist);
  stage = installation + '/active';
  await transition('active', 2);
  assert.equal(cli('status', installation).data.state, 'active');
  if (channel) await sync();
  return { ...client, probe, wire, sync, rotate, transition, status, installation, clientId: pair.client_id };
}

async function link(ctx, site) {
  const { installation, wire } = site;
  const call = async (actor, action, data = {}, expected = 200) => {
    const result = await actor.client.post('adapter', { action, installation, ...data });
    assert.equal(result.status, expected, action);
    return result.body;
  };
  await call(ctx.north, 'begin-link', {}, 403);
  const { id, challenge } = await call(ctx.artist, 'begin-link');
  assert.equal((await wire('prove', { id, challenge, local_id, method: 'interactive' })).ok, true);
  await call(ctx.artist, 'consent', { id, local_id, accept: true });
  const result = await wire('activate', { id, local_id, receipt_id: randomUUID() });
  assert.equal(result.ok, true);
  assert.equal(result.local_id, local_id);
  assert.ok(result.link_id);
  return result.link_id;
}

async function requestArticle(ctx, site, target = article) {
  const { owner, artist, product } = ctx;
  const profile = randomUUID();
  const rules = [{ ...target, product: 'studio.wiki', installation_id: site.installation, days: 2 }];
  const { version } = await access(owner, 'publish', { project, profile, expected: 0, rules });
  const expires = new Date(Date.now() + 86400000).toISOString();
  const batch = await access(owner, 'draft', { project, profile, version, subject: artist.id, teams: [], expires });
  assert.equal(batch.requests.length, 1);
  let [row] = batch.requests;
  for (const [actor, action] of [[owner, 'submit'], [owner, 'lead'], [product, 'owner']]) {
    row = await access(actor, action, { id: row.id, expected: row.version });
    if (row.status === 'unsupported') break;
  }
  return row;
}

// Callable by other integration tests. Never persist or serialize the returned access token.
export async function grantArticle(ctx, site) {
  const link_id = await link(ctx, site);
  const token = await site.login();
  const check = (state, change = {}, status) => site.wire('check', { ...article, principal_id: ctx.artist.id,
    access_token: token, project_id: project, local_id, sequence: state.sequence, generation: state.generation,
    ...change }, status);
  assert.equal((await check(await site.sync())).allowed, false);
  assert.equal((await requestArticle(ctx, site)).status, 'applying');
  const state = await site.sync();
  assert.equal((await check(state)).allowed, true);
  assert.equal((await check(state, { project_id: 'north' })).allowed, false);
  assert.equal((await check(state, { object_id: 'unsupported' })).allowed, false);
  assert.equal((await check(state, { operation: 'article.edit' })).allowed, false);
  return { token, link_id, state, check };
}

export function withExtension(ctx, installation, name, test) {
  const channel = name ? peer(ctx.lab, name) : null;
  const params = { installation, product: name ? 'studio.wiki' : 'studio.chat',
    adapter_fingerprint: channel?.fingerprint ?? null };
  return withProbe(ctx.lab, params, async probe => test(await connect(ctx, probe, installation, channel)));
}

async function verifyLogout(ctx, site, token, state = 'paused', version = 4) {
  await assert.rejects(site.rp.userinfo(token));
  for (let i = 0; i < 120; i++) {
    if (site.probe.state.logouts.length && !(await site.status(state, version)).waiting) {
      const result = await site.rp.verifyLogout(site.probe.state.logouts.at(-1));
      assert.equal(result.sub, ctx.artist.id);
      return;
    }
    await sleep(100);
  }
  throw Error('Back-channel logout timeout');
}

async function loginOnly(ctx) {
  await withExtension(ctx, 'chat-one', null, async chat => {
    stage = 'login-only';
    const token = await chat.login();
    await chat.denied(ctx.north, 403);
    await api(ctx.lab)('whoami', undefined, 401, { Authorization: 'Bearer ' + token });
    await chat.wire('probe', {}, 403, peer(ctx.lab, 'd'));
    const { rows } = await ctx.lab.db.migrator.query(`
      SELECT t.fingerprint IS NULL AS unbound,
        NOT EXISTS(SELECT FROM psina.adapter_registry r WHERE r.installation_id=t.installation_id) AS no_adapter,
        NOT EXISTS(SELECT FROM psina.access_targets a WHERE a.installation_id=t.installation_id) AS no_rights
      FROM psina.extension_trust t WHERE installation_id=$1`, [chat.installation]);
    assert.deepEqual(rows, [{ unbound: true, no_adapter: true, no_rights: true }]);
    // A redirect is not an acknowledgement, even for an installation without a stream.
    chat.probe.state.fault = 'redirect';
    assert.equal((await chat.transition('paused', 3)).waiting, true);
    for (let i = 0; i < 80 && !chat.probe.state.logouts.length; i++) await sleep(100);
    assert.ok(chat.probe.state.logouts.length > 0);
    await ctx.admin(operation(chat.installation, 'plan'),
      { expected_version: 4, state: 'disabled', permissions: [], audience: 'team' }, 403);
    assert.equal((await chat.status('paused', 4)).waiting, true);
    chat.probe.state.fault = null;
    await verifyLogout(ctx, chat, token);
    assert.ok(chat.probe.state.logouts.length >= 2 && chat.probe.state.unexpected === 0);
    await chat.transition('disabled', 4);
  });
}

async function noLiveRights(ctx, site) {
  const { rows } = await ctx.lab.db.migrator.query(`
    SELECT g.id FROM psina.access_requests r JOIN psina.access_grants g ON g.request_id=r.id
    WHERE r.installation_id=$1 AND psina.grant_live(g.id)`, [site.installation]);
  assert.equal(rows.length, 0);
}

async function expireAndReturn(ctx, site) {
  stage = 'membership-expiry';
  const { lab, product } = ctx;
  const add = seconds => lab.db.migrator.query(`
    INSERT INTO psina.memberships(id,studio_id,principal_id,project_id,role,basis,ends_at)
    SELECT gen_random_uuid()::text,studio_id,id,$2,'lead','direct',
        clock_timestamp()+make_interval(secs=>$3) FROM psina.principals WHERE id=$1
    RETURNING floor(extract(epoch FROM ends_at))::bigint AS deadline`, [product.id, project, seconds]);
  const { rows: [{ deadline }] } = await add(6);
  const begin = async () => {
    const start = await site.rp.start();
    const response = await exchange(start.url, lab.ca, 'GET', { Cookie: product.client.cookie });
    assert.ok([302,303].includes(response.status));
    return [start, response.headers.location];
  };
  const current = await site.rp.finish(...await begin());
  assert.ok(current.claims.exp <= Number(deadline));
  const late = await begin();
  await sleep(6200);
  await site.denied(product, 403);
  await add(120);
  await assert.rejects(site.rp.finish(...late));
  await assert.rejects(site.rp.userinfo(current.accessToken));
  await site.login(product);
}

async function exercise(ctx, a, b) {
  const { lab, artist, product, owner } = ctx;
  assert.notEqual(a.clientId, b.clientId);
  stage = 'cross-installation';
  const first = await grantArticle(ctx, a);
  const second = await grantArticle(ctx, b);
  assert.notEqual(first.link_id, second.link_id);
  await a.denied(ctx.north, 403);
  assert.equal((await first.check(first.state, { access_token: second.token })).allowed, false);
  assert.equal((await second.check(second.state, { access_token: first.token })).allowed, false);
  await a.wire('snapshot', {}, 403, peer(lab, 'b'));
  const unsupported = await requestArticle(ctx, a, { ...article, object_id: 'unsupported' });
  assert.equal(unsupported.status, 'unsupported');
  const blocked = await owner.client.post('access', { action: 'publish', project, profile: randomUUID(),
    expected: 0, rules: [{ ...article, object_id: 'unmapped', product: 'studio.wiki',
      installation_id: a.installation, days: 2 }] });
  assert.equal(blocked.status, 403);
  const unrelated = async () => {
    assert.equal((await second.check(second.state)).allowed, true);
    assert.equal((await b.rp.userinfo(second.token)).sub, artist.id);
    assert.equal((await b.status('active', 3)).waiting, false);
    assert.equal(b.probe.state.logouts.length, 0);
  };
  stage = 'withdrawal';
  const pending = await requestArticle(ctx, a);
  assert.equal(pending.status, 'applying');
  const stale = await a.wire('snapshot');
  assert.ok(stale.pending.some(x => x.request_id === pending.id && x.action === 'apply'));
  // An adapter has pulled its plan and gone offline before sending a receipt.
  const paused = await a.transition('paused', 3);
  assert.equal(paused.waiting, true);
  await noLiveRights(ctx, a);
  await first.check(first.state, {}, 403);
  await a.wire('ack', ack(stale), 403);
  assert.equal((await a.status('paused', 4)).waiting, true);
  await ctx.admin(operation(a.installation, 'plan'),
    { expected_version: 4, state: 'disabled', permissions: [article.operation], audience: 'team' }, 403);
  const started = performance.now();
  const drained = await a.sync();
  const withdrawalMs = Math.ceil(performance.now() - started);
  assert.ok(withdrawalMs <= 10000);
  assert.ok(drained.generation > stale.generation && drained.sequence > stale.sequence);
  assert.equal(drained.assignments.length, 0);
  await a.wire('ack', ack(stale), 403);
  await noLiveRights(ctx, a);
  await verifyLogout(ctx, a, first.token);
  await unrelated();

  stage = 'rotation';
  await a.rotate(peer(lab, 'c'));
  await unrelated();
  stage = 'reactivation';
  await a.transition('verified', 4);
  await a.denied(artist);
  await a.transition('active', 5);
  const renewed = await a.login();
  const resumed = await a.sync();
  assert.equal(resumed.assignments.length, 0);
  assert.equal((await first.check(resumed)).allowed, false);
  assert.equal((await first.check(resumed, { access_token: renewed })).allowed, false);
  await noLiveRights(ctx, a);
  await a.transition('paused', 6);
  await a.sync();
  await verifyLogout(ctx, a, renewed, 'paused', 7);
  await a.transition('disabled', 7);
  await a.denied(artist);
  await unrelated();

  stage = 'narrowing';
  const narrowed = { state: 'active', expected_version: 3, permissions: [article.operation], audience: 'leads' };
  const path = command => operation(b.installation, command);
  const { data: { plan_digest } } = await ctx.admin(path('plan'), narrowed);
  await ctx.admin(path('apply'), { ...narrowed, plan_digest, ...key() });
  await b.sync();
  await b.status('active', 4);
  await noLiveRights(ctx, b);
  await verifyLogout(ctx, b, second.token, 'active');
  await b.denied(artist, 403);
  const ownerToken = await b.login(owner);
  assert.equal((await second.check(await b.sync())).allowed, false);
  await expireAndReturn(ctx, b);

  stage = 'audit';
  const { rows } = await lab.db.migrator.query(`
    SELECT actor_id,operation,details FROM psina.extension_history
      WHERE installation_id=$1`, [b.installation]);
  assert.ok(rows.some(x => x.actor_id === owner.id));
  assert.ok(rows.some(x => x.actor_id === product.id && JSON.stringify(x.details).includes('leads')));
  assert.ok(!/client_secret|access_token|private.key|password|__Host-/i.test(JSON.stringify(rows)));
  lab.command('extension-admin', product.id, 'disable');
  await ctx.admin(path('plan'), { ...narrowed, expected_version: 4, state: 'paused' }, 403);
  await lab.db.migrator.query("UPDATE psina.sessions SET mfa=clock_timestamp()-interval '6 minutes' WHERE principal_id=$1",
    [owner.id]);
  const expired = await ctx.lead(path('apply'), { ...narrowed, expected_version: 4, plan_digest, ...key() }, 403);
  assert.equal(expired.reason, 'mfa_required');
  stage = 'publisher-withdrawal';
  lab.command('extension-distrust', 'acme');
  await assert.rejects(b.rp.userinfo(ownerToken));
  await b.denied(owner);
  const withdrawn = await lab.db.migrator.query(`
    SELECT e.state,e.generation FROM psina.extension_installations e
    JOIN psina.extension_withdrawals w USING(installation_id,generation) WHERE e.installation_id=$1`,
    [b.installation]);
  assert.equal(withdrawn.rowCount, 1);
  assert.equal(withdrawn.rows[0].state, 'paused');
  assert.equal(Number(withdrawn.rows[0].generation), 5);
  return { withdrawalMs, auditRows: rows.length, isolatedClients: true, revoked: true, rotation: true,
    loginOnly: true, staleAckRejected: true, reactivatedWithoutGrants: true, narrowed: true,
    expiredDenied: true, publisherWithdrawn: true };
}

// Carry a real pending owner bootstrap over 037. A complete four-product fixture
// has permanent owners and cannot legally bootstrap; migrate.mjs covers that path.
export async function withLifecycle(test, { upgrade = false } = {}) {
  let ticket;
  async function beforeMigration(db) {
    await install037(db.migrator);
    ticket = randomBytes(32).toString('base64url');
    const { rows } = await db.migrator.query("SELECT psina.bootstrap('tide','owner',$1) AS ok",
      [createHash('sha256').update(ticket).digest()]);
    assert.equal(rows[0].ok, true);
  }
  return withAccounts(async lab => {
    const binary = sha(readFileSync(lab.service));
    stage = 'accounts';
    const ctx = await setup(lab, ticket);
    const report = await test(ctx);
    assert.equal(sha(readFileSync(lab.service)), binary);
    return { upgrade, binary, ...report };
  }, { oidc: true, adapters: true, beforeMigration: upgrade ? beforeMigration : undefined });
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const runs = [];
  try {
    for (const upgrade of [false, true]) {
      runs.push(await withLifecycle(async ctx => {
        await loginOnly(ctx);
        return withExtension(ctx, 'wiki-one', 'a', a =>
          withExtension(ctx, 'wiki-two', 'b', b => exercise(ctx, a, b)));
      }, { upgrade }));
    }
    const report = JSON.stringify({ test: 'T175-T176', os: process.platform, node: process.version, runs });
    if (process.env.RUNNER_TEMP) writeFileSync(join(process.env.RUNNER_TEMP, 'extension-lifecycle.json'),
      report + '\n', { flag: 'wx' });
    console.log(report);
  } catch (error) {
    const code = /^[A-Z0-9_]{1,32}$/.test(error.code) ? error.code : 'FAILED';
    const line = error.stack?.match(/lifecycle\.mjs:(\d+):/)?.[1] ?? null;
    const status = n => Number.isInteger(n) && n >= 0 && n <= 599 ? n : undefined;
    const route = error.message?.match(/^(extensions\/[a-z0-9/-]+|whoami) \/ [0-9]{3} \/ ([a-z_]+)$/);
    console.error(JSON.stringify({ test: 'T175-T176', upgrade: runs.length === 1, code, stage, line,
      route: route?.[1], reason: route?.[2], expected: status(error.expected), actual: status(error.actual) }));
    process.exitCode = 1;
  }
}
