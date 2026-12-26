import assert from 'node:assert/strict';

const reserve = async (client, login, source) =>
  (await client.query('SELECT psina.try_login($1,$2) AS ok', [login, source])).rows[0].ok;
const success = (client, login, source) =>
  client.query('SELECT psina.login_ok($1,$2)', [login, source]);

export async function testAttempts(db) {
  const { app, migrator } = db;
  const clear = () => migrator.query('TRUNCATE psina.login_attempts');
  const count = async () => (await migrator.query(
    'SELECT count(*)::int AS n FROM psina.login_attempts')).rows[0].n;
  const peers = await Promise.all(Array.from({ length: 8 },
    () => db.connect('psina_app', db.appPassword)));
  try {
    await assert.rejects(app.query('SELECT * FROM psina.login_attempts'), { code: '42501' });
    await clear();
    assert.equal(await reserve(app, null, 'ip1'), false);
    assert.equal(await reserve(app, 'alice', ''), false);
    // Independent clients, varying only one of the two dimensions.
    for (const byLogin of [true, false]) {
      const results = await Promise.all(peers.map((p, i) =>
        reserve(p, byLogin ? 'alice' : 'user' + i, byLogin ? 'ip' + i : 'ip0')));
      assert.equal(results.filter(Boolean).length, 5);
      assert.equal(await count(), 5);
      await clear();
    }

    // The successful request started before a newer failure on the same pair.
    await reserve(app, 'alice', 'ip1');
    await reserve(app, 'alice', 'ip2');
    await reserve(app, 'other', 'ip1');
    await reserve(app, 'alice', 'ip1');
    await reserve(peers[0], 'alice', 'ip1');
    await success(peers[1], 'alice', 'ip1');
    assert.equal(await count(), 5);
    await success(app, 'alice', 'ip1');
    assert.deepEqual((await migrator.query(
      'SELECT login,source FROM psina.login_attempts ORDER BY id')).rows, [
      { login: 'alice', source: 'ip2' }, { login: 'other', source: 'ip1' },
      { login: 'alice', source: 'ip1' },
    ]);
    await success(peers[0], 'other', 'ip1');
    assert.equal(await count(), 3);

    await clear();
    const attempt = () => reserve(app, 'alice', 'ip1');
    for (let i = 0; i < 5; i++) assert.equal(await attempt(), true);
    assert.equal(await attempt(), false);
    const age = seconds => migrator.query(
      'UPDATE psina.login_attempts SET reserved_at=clock_timestamp()-make_interval(secs=>$1)', [seconds]);
    await age(3);
    assert.equal(await attempt(), true);
    assert.equal(await attempt(), false);
    await migrator.query(`
      INSERT INTO psina.login_attempts(login,source,reserved_at)
      SELECT 'alice','ip1',clock_timestamp()-interval '10 minutes' FROM generate_series(1,10)`);
    await age(600);
    assert.equal(await attempt(), false);
    await age(900);
    assert.equal(await attempt(), true);
    assert.equal(await count(), 1);
    await success(app, 'alice', 'ip1');
    assert.equal(await count(), 0);
  } finally {
    await Promise.all(peers.map(p => p.end()));
    await clear();
  }
}
