import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { withAccounts } from './account-lab.mjs';
import { testEnrollment } from './test-enrollment.mjs';

const value = async (client, sql, args = []) => Object.values((await client.query(sql, args)).rows[0])[0];
const token = () => randomBytes(32);

// Two owners may each see another person at the start of their transactions.
// The final check must still observe the first commit in the other connection.
async function ownerRace({ admin, migrator, connect, migratorPassword }, owner, artist) {
  const block = "UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1";
  const revoke = "UPDATE psina.memberships SET status='revoked',version=version+1 WHERE role='owner'";
  await assert.rejects(migrator.query(block, [owner]), { code: '23514' });
  await assert.rejects(migrator.query(revoke), { code: '23514' });
  for (const column of ['starts_at', 'ends_at']) {
    await assert.rejects(migrator.query(`UPDATE psina.memberships
      SET ${column}=clock_timestamp()+interval '1 day',version=version+1 WHERE role='owner'`), { code: '23514' });
  }

  await migrator.query(`INSERT INTO psina.memberships(id,studio_id,principal_id,role)
    VALUES ('second_owner','enrollment-test',$1,'owner')`, [artist]);
  const second = await connect('psina_migrator', migratorPassword);
  let open = false;
  let pending;
  try {
    await migrator.query('BEGIN');
    open = true;
    await migrator.query(block, [owner]);
    pending = Promise.allSettled([second.query(revoke + " AND id='second_owner'")]);
    const deadline = Date.now() + 5000;
    while (!await value(admin, 'SELECT $1::integer=ANY(pg_blocking_pids($2))', [migrator.processID, second.processID])) {
      assert(Date.now() < deadline, 'expected competing owner change to wait');
      await sleep(20);
    }
    await migrator.query('COMMIT');
    open = false;
    const [result] = await pending;
    assert.equal(result.status, 'rejected');
    assert.equal(result.reason.code, '23514');
    assert.equal(await value(migrator, 'SELECT psina.is_owner($1)', [owner]), false);
    assert.equal(await value(migrator, 'SELECT psina.is_owner($1)', [artist]), true);
  } finally {
    if (open) await migrator.query('ROLLBACK');
    await pending;
    await second.end();
  }
}

await withAccounts(async ({ db }) => {
  await testEnrollment(db);
  const { migrator, app } = db;
  const uid = login => value(app, 'SELECT principal_id FROM psina.local_accounts WHERE login=$1', [login]);
  const owner = await uid('owner');
  const artist = await uid('artist');
  // SQL-layer verifier fixture. Actual Argon2id and factor checks run in the HTTPS suite.
  const phc = '$argon2id$placeholder-for-sql-only-testing$12345';
  const identify = (login='artist', reason='in_person') =>
    value(migrator, 'SELECT psina.identify($1,$2)', [login,reason]);
  const approve = proof => value(app, "SELECT psina.approve_reset($1,'artist',$2)", [owner,proof]);
  const rescue = (proof,login='owner') => value(app, 'SELECT psina.rescue_owner($1,$2)', [login,proof]);
  const recover = (proof,login='artist',studio='enrollment-test') =>
    value(app, 'SELECT psina.recover($1,$2,$3,$4)', [studio,login,proof,phc]);
  const bump = id => value(app, 'SELECT psina.bump_epoch($1)', [id]);
  const epoch = id => value(app, 'SELECT psina.live_epoch($1)', [id]);
  const expire = status => migrator.query(
    'UPDATE psina.reset_requests SET expires_at=clock_timestamp() WHERE status=$1', [status]);

  await assert.rejects(app.query("SELECT psina.identify('artist','in_person')"), { code: '42501' });
  await assert.rejects(app.query('SELECT * FROM psina.reset_requests'), { code: '42501' });
  assert.equal(await identify('owner'), false);
  assert.equal(await identify('artist','unverified'), false);
  assert.equal(await approve(token()), false);
  assert.equal(await rescue(token(), 'artist'), false);
  assert.equal(await identify(), true);
  await expire('identified');
  assert.equal(await approve(token()), false);
  assert.equal(await identify(), true);
  await bump(artist);
  assert.equal(await approve(token()), false);

  for (const scenario of ['expired', 'changed_target', 'changed_owner', 'success']) {
    const proof = token();
    assert.equal(await identify('artist', 'staff_record'), true);
    assert.equal(await approve(proof), true);
    assert.equal(await approve(token()), false);
    if (scenario === 'expired') await expire('issued');
    if (scenario === 'changed_target') await bump(artist);
    if (scenario === 'changed_owner') await bump(owner);
    if (scenario === 'success') {
      const before = await epoch(artist);
      assert.equal(await recover(proof, 'owner'), null);
      assert.equal(await recover(proof, 'artist', 'other'), null);
      await app.query('BEGIN');
      try {
        assert.equal(await recover(proof), artist);
      } finally {
        await app.query('ROLLBACK');
      }
      assert.equal(await epoch(artist), before);
      assert.equal(await recover(proof), artist);
      assert.notEqual(await epoch(artist), before);
    }
    assert.equal(await recover(proof), null);
  }

  const old = token(), current = token();
  assert.equal(await rescue(old), true);
  assert.equal(await rescue(current), true);
  assert.equal(await recover(old, 'owner'), null);
  const before = await epoch(owner);
  assert.equal(await recover(current, 'owner'), owner);
  assert.notEqual(await epoch(owner), before);
  assert.equal(await recover(current, 'owner'), null);
  const events = await migrator.query(`SELECT reason FROM psina.auth_events
    WHERE action='recover' AND reason<>'denied' ORDER BY reason`);
  assert.deepEqual(events.rows, [{ reason:'emergency_mfa' }, { reason:'staff_record' }]);

  await ownerRace(db, owner, artist);
  console.log(JSON.stringify({ resetSql:'ok', staleRejected:true, resetRollback:true,
    lastOwnerProtected:true, ownerRace:'one remaining' }));
});
