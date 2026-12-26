import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { withAccounts } from './account-lab.mjs';

const bytes = () => randomBytes(32);
const callback = 'https://lode.example.test/callback';
const loopback = 'http://127.0.0.1:49152/callback';
const value = async (client, sql, args = []) => Object.values((await client.query(sql, args)).rows[0])[0];
const denied = operation => assert.rejects(operation, { code: '42501' });
const invalid = operation => assert.rejects(operation, { code: '23514' });

// Insert synthetic proof digests only. No signing material, bearer tokens or real identities.
await withAccounts(async ({ db }) => {
  const { migrator, app, admin } = db;
  const session = () => value(app, `INSERT INTO psina.sessions
      (principal_id,epoch,verifier,csrf,browser,source)
      VALUES ('person',psina.live_epoch('person'),$1,$2,'test','loopback') RETURNING id`, [bytes(), bytes()]);
  const issue = (client, id, uri, verifier = bytes()) => value(app, `
    INSERT INTO psina.oidc_codes(verifier,client_id,session_id,redirect_uri,nonce,challenge)
    VALUES ($1,$2,$3,$4,'nonce',$5)
    RETURNING expires_at BETWEEN statement_timestamp()+interval '60 seconds'
                             AND clock_timestamp()+interval '60 seconds'`,
    [verifier, client, id, uri, bytes().toString('base64url')]);
  const grant = (client, id, subject = 'person') => value(app, `
    INSERT INTO psina.oidc_grants(client_id,session_id,principal_id,kid,access_hash)
    VALUES ($1,$2,$3,'test-key',$4) RETURNING sid`, [client, id, subject, bytes()]);
  const revoked = sid => value(app, 'SELECT revoked_at IS NOT NULL FROM psina.oidc_grants WHERE sid=$1', [sid]);
  const queued = sid => value(app, 'SELECT count(*)::int FROM psina.logout_queue WHERE sid=$1', [sid]);
  const clientToggle = enabled =>
    migrator.query("UPDATE psina.oidc_clients SET enabled=$1 WHERE client_id='second'", [enabled]);

  await migrator.query(`
    INSERT INTO psina.studios(id,name) VALUES ('lab','Lab');
    INSERT INTO psina.principals(id,studio_id,display_name)
      VALUES ('person','lab','Test'),('owner','lab','Owner');
    INSERT INTO psina.local_accounts(principal_id,login,password_hash)
      VALUES ('person','test_user','$argon2id$placeholder-for-sql-only-testing$fixture'),
             ('owner','test_owner','$argon2id$placeholder-for-sql-only-testing$fixture');
    INSERT INTO psina.memberships(id,studio_id,principal_id,role)
      VALUES ('member','lab','owner','owner');
  `);
  await migrator.query(`INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri,secret_hash,logout_uri)
    VALUES ('first','web',$1,$2,'https://lode.example.test/logout'),
           ('second','web','https://task.example.test/callback',$3,'https://task.example.test/logout'),
           ('cli','native','http://127.0.0.1/callback',NULL,NULL)`, [callback, bytes(), bytes()]);
  await invalid(migrator.query(`INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri)
    VALUES ('bad','web','https://bad.example.test/return')`));
  await invalid(migrator.query(`INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri,secret_hash)
    VALUES ('bad','native','http://127.0.0.1/callback',$1)`, [bytes()]));
  await denied(app.query('INSERT INTO psina.oidc_clients DEFAULT VALUES'));
  await denied(app.query('UPDATE psina.oidc_clients SET enabled=false'));
  await denied(app.query('DELETE FROM psina.oidc_grants'));
  await denied(app.query('UPDATE psina.oidc_grants SET expires_at=now()'));
  await denied(app.query('UPDATE psina.logout_queue SET jti=gen_random_uuid()'));
  await denied(app.query('DELETE FROM psina.logout_queue'));

  const a = await session();
  const b = await session();
  assert.equal(await value(app, 'SELECT login_factor FROM psina.sessions WHERE id=$1', [a]), 'unknown');
  await app.query("UPDATE psina.sessions SET login_factor='otp' WHERE id=$1", [a]);
  await invalid(app.query("UPDATE psina.sessions SET login_factor='other' WHERE id=$1", [a]));
  await invalid(issue('missing', a, callback));
  await invalid(issue('first', a, callback.toUpperCase()));
  await invalid(app.query(`INSERT INTO psina.oidc_codes
    (verifier,client_id,session_id,redirect_uri,nonce,challenge,expires_at)
    VALUES ($1,'first',$2,$3,'nonce',$4,clock_timestamp()+interval '10 minutes')`,
    [bytes(), a, callback, bytes().toString('base64url')]));
  await invalid(app.query(`INSERT INTO psina.oidc_grants
    (client_id,session_id,principal_id,kid,access_hash,expires_at)
    VALUES ('first',$1,'person','test-key',$2,clock_timestamp()+interval '10 minutes')`, [a, bytes()]));
  for (const uri of ['http://127.0.0.1/callback', 'http://127.0.0.1:0/callback',
    'http://127.0.0.1:65536/callback', 'http://localhost:9000/callback', loopback + '/']) {
    await invalid(issue('cli', a, uri));
  }
  assert(await issue('cli', a, loopback));
  const code = bytes();
  assert(await issue('first', a, callback, code));
  const consume = () => app.query('DELETE FROM psina.oidc_codes WHERE verifier=$1 RETURNING client_id', [code]);
  assert.equal((await consume()).rowCount, 1);
  assert.equal((await consume()).rowCount, 0);
  await invalid(grant('first', a, 'other'));
  const local = await grant('first', a);
  const neighbour = await grant('second', a);
  const cli = await grant('cli', a);
  const otherBrowser = await grant('first', b);
  assert.equal(new Set([local, neighbour, cli, otherBrowser]).size, 4);
  await app.query('UPDATE psina.oidc_grants SET revoked_at=clock_timestamp() WHERE sid=$1', [local]);
  assert(await revoked(local));
  assert.equal(await queued(local), 1);
  const jti = await value(app, 'SELECT jti FROM psina.logout_queue WHERE sid=$1', [local]);
  assert.equal(await revoked(neighbour), false);
  assert.equal(await revoked(otherBrowser), false);
  await invalid(app.query('UPDATE psina.oidc_grants SET revoked_at=NULL WHERE sid=$1', [local]));
  await invalid(migrator.query('DELETE FROM psina.oidc_grants WHERE sid=$1', [otherBrowser]));

  // The RP may still hold its own session after its access token expires.
  await migrator.query('UPDATE psina.oidc_grants SET expires_at=clock_timestamp() WHERE sid=$1', [neighbour]);
  await app.query('DELETE FROM psina.sessions WHERE id=$1', [a]);
  assert.equal(await value(app,'SELECT count(*)::int FROM psina.oidc_codes WHERE session_id=$1',[a]), 0);
  assert(await revoked(neighbour));
  assert.equal(await queued(neighbour), 1);
  assert(await revoked(cli));
  assert.equal(await queued(cli), 0);
  assert.equal(await revoked(otherBrowser), false);
  assert.equal(await queued(local), 1);
  await app.query(`UPDATE psina.logout_queue SET attempts=attempts+1,next_at=clock_timestamp()+interval '1 minute'
    WHERE sid=$1`, [local]);
  await app.query('UPDATE psina.logout_queue SET ack_at=clock_timestamp() WHERE sid=$1', [local]);
  assert.equal(await value(app, 'SELECT jti FROM psina.logout_queue WHERE sid=$1', [local]), jti);
  await invalid(grant('first', a));
  await invalid(issue('first', a, callback));

  const disabled = await grant('second', b);
  await issue('second', b, 'https://task.example.test/callback');
  await clientToggle(false);
  assert(await revoked(disabled));
  await invalid(grant('second', b));
  await invalid(issue('second', b, 'https://task.example.test/callback'));
  await clientToggle(true);
  assert(await revoked(disabled));
  assert.equal(await value(app, "SELECT count(*)::int FROM psina.oidc_codes WHERE client_id='second'"), 0);

  await issue('first', b, callback);
  await app.query("SELECT psina.bump_epoch('person')");
  assert(await revoked(otherBrowser));
  assert.equal(await value(app, 'SELECT count(*)::int FROM psina.oidc_codes'), 0);
  await invalid(grant('first', b));
  await invalid(issue('first', b, callback));

  const stale = await session();
  await app.query("UPDATE psina.sessions SET seen=clock_timestamp()-interval '30 minutes' WHERE id=$1", [stale]);
  await invalid(issue('first', stale, callback));
  const fresh = await session();
  const blocked = await grant('first', fresh);
  await migrator.query("UPDATE psina.principals SET status='blocked',version=version+1 WHERE id='person'");
  assert(await revoked(blocked));
  assert.equal(await queued(blocked), 1);
  await migrator.query("UPDATE psina.principals SET status='active',version=version+1 WHERE id='person'");
  assert.equal(await queued(blocked), 1);
  const compromised = await session();
  const oldKeySid = await grant('first', compromised);
  const sibling = await value(app, `INSERT INTO psina.oidc_grants(client_id,session_id,principal_id,kid,access_hash)
    VALUES ('second',$1,'person','other-key',$2) RETURNING sid`, [compromised, bytes()]);
  await migrator.query(`WITH affected AS (
    UPDATE psina.oidc_grants SET revoked_at=clock_timestamp()
    WHERE kid='test-key' AND revoked_at IS NULL RETURNING session_id
  ) DELETE FROM psina.sessions WHERE id IN (SELECT session_id FROM affected)`);
  for (const sid of [oldKeySid, sibling]) {
    assert(await revoked(sid));
    assert.equal(await queued(sid), 1);
  }

  // A logout racing with issuance must see the just-committed product grant.
  const concurrent = await db.connect('psina_app', db.appPassword);
  const device = await session();
  let pending;
  let open = false;
  try {
    await app.query('BEGIN');
    open = true;
    const racing = await grant('first', device);
    pending = Promise.allSettled([concurrent.query('DELETE FROM psina.sessions WHERE id=$1', [device])]);
    const deadline = Date.now() + 5000;
    while (!await value(admin,'SELECT $1::integer=ANY(pg_blocking_pids($2))',[app.processID,concurrent.processID])) {
      assert(Date.now() < deadline, 'logout did not wait for concurrent issuance');
      await sleep(20);
    }
    await app.query('COMMIT');
    open = false;
    const [result] = await pending;
    if (result.status === 'rejected') throw result.reason;
    assert.equal(result.value.rowCount, 1);
    assert(await revoked(racing));
    assert.equal(await queued(racing), 1);
  } finally {
    if (open) await app.query('ROLLBACK');
    await pending;
    await concurrent.end();
  }
  console.log(JSON.stringify({ oidcSql: 'ok', clientIsolation: true, terminalRevocation: true,
    logoutAfterAccessExpiry: true, stableJti: true, concurrentLogout: true }));
});
