import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const scalar = async (client, stmt, values = []) =>
  Object.values((await client.query(stmt, values)).rows[0])[0];
const bootstrap = 'SELECT psina.bootstrap($1,$2,$3)';
const activate = 'SELECT psina.activate($1,$2,$3,$4)';
const invite = 'SELECT psina.invite($1,$2,$3)';
const cancel = 'SELECT psina.cancel_invite($1,$2)';
const confirm = 'SELECT psina.confirm_account($1,$2)';

// Verify actual contention on separate backends, not only two serial requests.
async function redeemTogether({ app, admin, connect, appPassword }, args) {
  const other = await connect('psina_app', appPassword);
  let open = false;
  let pending;
  try {
    await app.query('BEGIN');
    open = true;
    const winner = await scalar(app, activate, args);
    assert.ok(winner);
    pending = Promise.allSettled([scalar(other, activate, args)]);
    const deadline = Date.now() + 5000;
    while (!await scalar(admin, 'SELECT $1::integer=ANY(pg_blocking_pids($2))', [app.processID, other.processID])) {
      assert(Date.now() < deadline, 'redemptions did not overlap');
      await sleep(20);
    }
    await app.query('COMMIT');
    open = false;
    const [loser] = await pending;
    if (loser.status === 'rejected') throw loser.reason;
    assert.equal(loser.value, null);
    return winner;
  } finally {
    if (open) await app.query('ROLLBACK');
    await pending;
    await other.end();
  }
}

// Requires a dedicated empty cluster. The verifier fixture is never used to log in.
export async function testEnrollment(db) {
  const { admin, migrator, app } = db;
  const studio = 'enrollment-test';
  const secrets = [];
  function token() {
    const raw = randomBytes(32).toString('hex');
    const digest = createHash('sha256').update(raw).digest();
    secrets.push(raw, digest.toString('hex'));
    return digest;
  }
  const phc = '$argon2id$v=19$m=65536,t=3,p=1$' + randomBytes(16).toString('base64url') +
    '$' + randomBytes(32).toString('base64url');
  secrets.push(phc);
  const issue = hash => scalar(migrator, bootstrap, [studio, 'owner', hash]);
  const redeem = (login, hash) => scalar(app, activate, [studio, login, hash, phc]);
  const expire = hash => migrator.query(`UPDATE psina.enrollments
      SET issued_at=clock_timestamp()-interval '1 minute', expires_at=clock_timestamp()
      WHERE token_hash=$1`, [hash]);
  const lifetime = hash => scalar(migrator,
    'SELECT extract(epoch FROM expires_at-issued_at)::integer FROM psina.enrollments WHERE token_hash=$1', [hash]);

  assert.equal(await scalar(migrator, 'SELECT count(*)::int FROM psina.studios'), 0);
  await assert.rejects(app.query(bootstrap, [studio, 'owner', token()]), { code: '42501' });
  for (const sql of [
    'SELECT * FROM psina.enrollments', 'DELETE FROM psina.enrollments',
    'INSERT INTO psina.local_accounts DEFAULT VALUES',
    "UPDATE psina.local_accounts SET login='other'", 'DELETE FROM psina.local_accounts',
    'SELECT * FROM psina.auth_events', 'DELETE FROM psina.auth_events',
    "UPDATE psina.auth_events SET action='forged'", 'SELECT psina.enrollment_studio(NULL)'
  ]) await assert.rejects(app.query(sql), { code: '42501' });

  assert.equal(await scalar(migrator, bootstrap, [studio, 'Invalid', token()]), false);
  assert.equal(await issue(Buffer.alloc(2)), false);
  const expired = token(), replaced = token(), current = token();
  assert.equal(await issue(expired), true);
  assert.equal(await lifetime(expired), 900);
  await expire(expired);
  assert.equal(await redeem('owner', expired), null);
  assert.equal(await issue(replaced), true);
  assert.equal(await issue(current), true);
  assert.equal(await issue(replaced), false);
  assert.equal(await redeem('owner', replaced), null);
  assert.equal(await redeem('other', current), null);
  assert.equal(await scalar(app, activate, ['wrong', 'owner', current, phc]), null);
  assert.equal(await scalar(app, activate, [studio, 'owner', current, 'invalid']), null);

  await app.query('BEGIN');
  try {
    assert.ok(await redeem('owner', current));
  } finally {
    await app.query('ROLLBACK');
  }
  const owner = await redeemTogether(db, [studio, 'owner', current, phc]);
  assert.equal(await issue(token()), false);
  assert.equal(await scalar(migrator, bootstrap, ['other', 'owner2', token()]), false);
  assert.equal(await redeem('owner', current), null);
  assert.equal(await scalar(migrator, "SELECT count(*)::int FROM psina.memberships WHERE role='owner'"), 1);
  assert.equal(await scalar(migrator, 'SELECT count(*)::int FROM psina.studios'), 1);
  const status = id => scalar(migrator, 'SELECT status FROM psina.principals WHERE id=$1', [id]);
  assert.equal(await status(owner), 'active');

  const send = hash => scalar(app, invite, [owner, 'artist', hash]);
  const cancelled = token(), stale = token(), previousEpoch = token(), active = token();
  assert.equal(await scalar(app, invite, ['unknown', 'artist', token()]), false);
  assert.equal(await scalar(app, invite, [owner, 'owner', token()]), false);
  assert.equal(await scalar(app, invite, [owner, 'Artist', token()]), false);
  assert.equal(await send(cancelled), true);
  assert.equal(await lifetime(cancelled), 172800);
  assert.equal(await send(token()), false);
  assert.equal(await scalar(app, cancel, ['unknown', 'artist']), false);
  assert.equal(await scalar(app, cancel, [owner, 'artist']), true);
  assert.equal(await redeem('artist', cancelled), null);
  assert.equal(await send(cancelled), false);
  assert.equal(await send(stale), true);
  await expire(stale);
  assert.equal(await redeem('artist', stale), null);
  assert.equal(await send(previousEpoch), true);
  await migrator.query("UPDATE psina.principals SET epoch=epoch+1,version=version+1 WHERE id=$1", [owner]);
  assert.equal(await redeem('artist', previousEpoch), null);
  assert.equal(await send(active), true);
  assert.equal(await redeem('another', active), null);
  assert.equal(await scalar(app, confirm, [owner, 'artist']), false);

  const employee = await redeemTogether(db, [studio, 'artist', active, phc]);
  assert.equal(await status(employee), 'pending');
  assert.equal(await scalar(app, confirm, [employee, 'artist']), false);
  assert.equal(await scalar(app, confirm, [owner, 'artist']), true);
  assert.equal(await status(employee), 'active');
  assert.equal(await scalar(app, confirm, [owner, 'artist']), false);
  assert.equal(await scalar(app, invite, [employee, 'other', token()]), false);
  assert.equal(await redeem('artist', active), null);
  assert.equal(await send(token()), false);
  assert.equal(await scalar(app, 'SELECT count(*)::int FROM psina.local_accounts'), 2);
  assert.equal(await scalar(migrator, 'SELECT count(*)::int FROM psina.memberships WHERE principal_id=$1', [employee]), 0);

  await admin.query('SET ROLE psina_auditor');
  try {
    await assert.rejects(admin.query('SELECT * FROM psina.local_accounts'), { code: '42501' });
    await assert.rejects(admin.query('SELECT * FROM psina.enrollments'), { code: '42501' });
    await assert.rejects(admin.query('DELETE FROM psina.auth_events'), { code: '42501' });
    const events = (await admin.query('SELECT * FROM psina.auth_events')).rows;
    assert.equal(events.filter(e => e.action === 'activate' && !e.reason).length, 2);
    assert(events.some(e => e.action === 'confirm_account' && e.actor_id === owner && e.target_id === employee));
    assert(events.some(e => e.action === 'activate' && e.reason === 'denied'));
    const output = JSON.stringify(events) + readFileSync(join(db.root, 'postgres.log'), 'utf8');
    assert(!secrets.some(secret => output.includes(secret)), 'sensitive data in audit or server log');
  } finally {
    await admin.query('RESET ROLE');
  }
  console.log(JSON.stringify({ enrollment: 'ok', concurrentRedemptions: 2, owners: 1,
    bootstrapSeconds: 900, inviteSeconds: 172800, pendingConfirmed: true, logSecrets: 0 }));
}
