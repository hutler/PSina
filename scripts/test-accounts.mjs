// T021/T022. Only synthetic identities, disposable PostgreSQL and verified loopback TLS.
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { totp, withAccounts } from './account-lab.mjs';

// Keep unexpected response contents (which might include credentials) out of CI output.
function success(response, label) {
  assert.equal(response.status, 200, label);
  return response.body;
}
function denied(response, label) {
  assert.equal(response.status, 403, label);
  assert.ok(response.body?.error === 'denied' && Object.keys(response.body).length === 1,
    label + ': expected a generic refusal');
}

await withAccounts(async ({db, client, bootstrap, restart, logs}) => {
  const {migrator} = db;
  const studio = 'tide';
  const secrets = new Set();
  const remember = value => {
    assert.ok(typeof value === 'string' && value.length > 0, 'Missing synthetic secret');
    secrets.add(value);
    return value;
  };
  const secret = () => remember(crypto.randomBytes(24).toString('base64url'));
  const password = secret();
  const owner = client('owner');
  const employee = client('employee');
  const outsider = client('visitor');
  const initial = login => remember(bootstrap(studio, login));
  const setup = async (browser, login, token) => {
    const link = {studio, login, token};
    const {seed, challenge} = success(await browser.post('setup', link), 'setup ' + login);
    remember(seed);
    remember(challenge);
    return {link, seed, challenge};
  };
  const activate = (browser, setup, password) => browser.post('activate', {
    ...setup.link, password, challenge:setup.challenge, code:totp(setup.seed)
  });
  const login = (browser, setup, password) => browser.post('login', {
    login:setup.link.login, password, code:totp(setup.seed, 1)
  });
  const issued = async (name, ttl) => {
    const {rows} = await migrator.query(
      "SELECT extract(epoch FROM expires_at-issued_at)::int AS ttl FROM psina.enrollments WHERE login=$1 AND status='issued'",
      [name]);
    assert.deepEqual(rows, [{ttl}]);
  };
  const expire = async name => {
    const {rowCount} = await migrator.query(
      "UPDATE psina.enrollments SET issued_at=issued_at-interval '3 days',expires_at=expires_at-interval '3 days' WHERE login=$1 AND status='issued'",
      [name]);
    assert.equal(rowCount, 1);
  };
  const accountState = async name => {
    const {rows} = await migrator.query('SELECT p.status,e.status AS ticket FROM psina.local_accounts a ' +
      'JOIN psina.principals p ON p.id=a.principal_id JOIN psina.enrollments e ON e.principal_id=p.id WHERE a.login=$1',
    [name]);
    return rows;
  };

  // Reissuance invalidates a prepared activation, even if its second factor was set up already.
  const replaced = await setup(owner, 'owner', initial('owner'));
  await issued('owner', 15 * 60);
  const stale = await setup(owner, 'owner', initial('owner'));
  denied(await activate(owner, replaced, password), 'superseded bootstrap');
  await expire('owner');
  denied(await activate(owner, stale, password), 'expired bootstrap');
  assert.deepEqual(await accountState('owner'), []);

  const first = await setup(owner, 'owner', initial('owner'));
  denied(await activate(owner, first, 'short'), 'password below minimum');
  const attempts = await Promise.all([activate(owner, first, password), activate(outsider, first, password)]);
  assert.deepEqual(attempts.map(r => r.status).sort(), [200,403], 'exactly one bootstrap winner');
  denied(attempts.find(r => r.status === 403), 'bootstrap loser');
  const {codes} = attempts.find(r => r.status === 200).body;
  assert.ok(codes?.length === 10 && new Set(codes).size === 10, 'expected ten distinct recovery codes');
  codes.forEach(remember);
  assert.deepEqual(await accountState('owner'), [{status:'active', ticket:'confirmed'}]);
  assert.equal((await migrator.query("SELECT count(*)::int AS n FROM psina.memberships WHERE role='owner'")).rows[0].n, 1);
  await restart();
  assert.throws(() => initial('another'), /bootstrap_denied/);
  denied(await activate(owner, first, password), 'consumed bootstrap after restart');
  success(await login(owner, first, password), 'owner login');
  assert.ok(owner.cookie.startsWith('__Host-psina=') && owner.csrf, 'missing owner session');

  const invite = async name => {
    const {token} = success(await owner.post('invite', {login:name}), 'owner invitation');
    await issued(name, 48 * 3600);
    return setup(employee, name, remember(token));
  };
  denied(await outsider.post('invite', {login:'other'}), 'anonymous invitation');
  const cancelled = await invite('cancelled');
  success(await owner.post('cancel', {login:'cancelled'}), 'cancel invitation');
  denied(await activate(employee, cancelled, password), 'cancelled invitation');
  const expired = await invite('expired');
  await expire('expired');
  denied(await activate(employee, expired, password), 'expired invitation');
  for (const name of ['cancelled', 'expired']) assert.deepEqual(await accountState(name), []);

  const worker = await invite('artist');
  const other = { ...worker, link:{ ...worker.link, login:'someone' } };
  denied(await activate(employee, other, password), 'wrong invitation recipient');
  assert.deepEqual(await accountState('someone'), []);
  const activated = success(await activate(employee, worker, password), 'correct recipient');
  activated.codes.forEach(remember);
  denied(await activate(employee, worker, password), 'invitation replay');
  assert.deepEqual(await accountState('artist'), [{status:'pending', ticket:'consumed'}]);
  denied(await login(employee, worker, password), 'waiting for owner');
  success(await owner.post('confirm', {login:'artist'}), 'owner confirmation');
  assert.deepEqual(await accountState('artist'), [{status:'active', ticket:'confirmed'}]);

  // Compare PHC metadata only. Never print a verifier, even on assertion failure.
  const hash = async name => (await migrator.query(
    'SELECT password_hash FROM psina.local_accounts WHERE login=$1', [name])).rows[0].password_hash;
  const currentProfile = '$argon2id$v=19$m=65536,t=3,p=1$';
  const original = await hash('artist');
  assert.ok(original.startsWith(currentProfile) && original !== await hash('owner'),
    'each account must have a unique Argon2id salt');

  // Node 24.7+ can independently generate a legacy verifier for the disposable user.
  const rehash = typeof crypto.argon2Sync === 'function';
  let enrolled = original;
  if (rehash) {
    const nonce = crypto.randomBytes(16);
    const tag = crypto.argon2Sync('argon2id', {message:password, nonce, parallelism:1,
      tagLength:32, memory:19456, passes:2});
    const encode = bytes => bytes.toString('base64').replace(/=+$/, '');
    enrolled = '$argon2id$v=19$m=19456,t=2,p=1$' + encode(nonce) + '$' + encode(tag);
    await migrator.query("UPDATE psina.local_accounts SET password_hash=$1 WHERE login='artist'", [enrolled]);
  }

  await migrator.query('TRUNCATE psina.login_attempts');
  denied(await login(outsider, worker, secret()), 'wrong password');
  denied(await login(outsider, { ...worker, link:{login:'unknown'} }, secret()), 'unknown login');
  // Model an already exhausted source/login budget without relying on Argon2 wall-clock time.
  const budget = await migrator.query("INSERT INTO psina.login_attempts(login,source,reserved_at) " +
    "SELECT 'artist',source,clock_timestamp() FROM (SELECT source FROM psina.login_attempts WHERE login='artist' LIMIT 1) a, generate_series(1,10)");
  assert.equal(budget.rowCount, 10);
  denied(await login(employee, worker, password), 'temporary limit');
  assert.ok(await hash('artist') === enrolled, 'failed login changed the verifier');
  await migrator.query("UPDATE psina.login_attempts SET reserved_at=clock_timestamp()-interval '16 minutes'");
  success(await login(employee, worker, password), 'login after window');
  const verified = await hash('artist');
  assert.ok(verified.startsWith(currentProfile) && (rehash ? verified !== enrolled : verified === original),
    'unexpected profile after successful login');
  denied(await employee.post('invite', {login:'other'}), 'employee cannot invite');

  const changed = secret();
  denied(await employee.post('password', { password:secret(), new_password:changed }), 'incorrect current password');
  success(await employee.post('password', {password, new_password:changed}), 'password change');
  const current = await hash('artist');
  assert.ok(verified !== current && current.startsWith(currentProfile), 'password verifier unchanged');
  // Move only the synthetic factor's replay marker, not the database or machine clock.
  await migrator.query("UPDATE psina.factors SET last_step=0 WHERE principal_id=(SELECT principal_id FROM psina.local_accounts WHERE login='artist')");
  denied(await login(outsider, worker, password), 'old password after change');
  success(await login(outsider, worker, changed), 'new password after change');

  await restart(); // collect even buffered output from the first two processes
  function checkRedacted(text, location) {
    for (const value of secrets) assert.ok(!text.includes(value), 'Unexpected cleartext in ' + location);
  }
  checkRedacted(logs(), 'service output');
  checkRedacted(readFileSync(join(db.root,'postgres.log'),'utf8'), 'database log');
  // No test secret in query text or parameters. Examine only this disposable database.
  const tables = await migrator.query("SELECT tablename FROM pg_tables WHERE schemaname='psina'");
  for (const {tablename} of tables.rows) {
    assert.match(tablename, /^[a-z_]+$/);
    const {rows} = await migrator.query('SELECT to_jsonb(t) FROM psina.' + tablename + ' t');
    checkRedacted(JSON.stringify(rows), tablename);
  }
  console.log(JSON.stringify({ https:true, bootstrapWinners:1, expiredRejected:true, cancelledRejected:true,
    pendingDenied:true, confirmed:true, uniformDenial:true, rateLimitRestored:true, passwordChanged:true,
    verifierUpgrade:rehash ? 'passed' : 'skipped: needs Node 24.7+', cleartextFound:false }));
});
