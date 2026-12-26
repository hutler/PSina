import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

const permission = 'SELECT psina.authorized($1,$2,$3,$4) AS allowed';
const change = 'SELECT psina.rename_checked($1,$2,$3,$4,$5) AS result';

async function roles({ app, migrator }) {
  const query = (sql, params) => migrator.query(sql, params);
  const can = async (actor, project, action, studio = 'p_main') =>
    (await query(permission, [studio, actor, project, action])).rows[0].allowed;
  const rename = async (actor, project, version = 1, studio = 'p_main') =>
    (await query(change, [studio, actor, project, 'Changed', version])).rows[0].result;

  await assert.rejects(app.query(permission, ['p_main', 'p_owner', 'p_tide', 'project.rename']), { code: '42501' });
  await assert.rejects(app.query(change, ['p_main', 'p_owner', 'p_tide', 'Changed', 1]), { code: '42501' });
  await query('BEGIN');
  try {
    await query(`
      INSERT INTO psina.studios (id,name) VALUES ('p_main','Main'),('p_other','Other');
      INSERT INTO psina.projects (studio_id,id,name) VALUES
        ('p_main','p_tide','Tide'),('p_main','p_private','Private'),('p_other','p_foreign','Tide');
      INSERT INTO psina.principals (studio_id,id,display_name) VALUES
        ('p_main','p_owner','Owner'),('p_main','p_admin','Admin'),
        ('p_main','p_lead','Lead'),('p_main','p_member','Member'),('p_other','p_external','Other owner');
      INSERT INTO psina.principals (studio_id,id,display_name,kind,owner_id) VALUES
        ('p_main','p_service','Service','service','p_owner'),('p_main','p_agent','Agent','agent','p_owner');
      INSERT INTO psina.memberships (id,studio_id,principal_id,project_id,role) VALUES
        ('p_m1','p_main','p_owner',NULL,'owner'),
        ('p_m2','p_main','p_admin',NULL,'admin'),
        ('p_m3','p_main','p_lead','p_tide','lead'),
        ('p_m4','p_main','p_member','p_tide','member'),
        ('p_m5','p_other','p_external',NULL,'owner'),
        ('p_m6','p_main','p_service','p_tide','lead'),
        ('p_m7','p_main','p_agent','p_tide','lead');
    `);

    const actors = ['p_owner', 'p_admin', 'p_lead', 'p_member'];
    const actions = [
      [null, 'admin.assign', ['p_owner']],
      [null, 'studio.transfer', ['p_owner']],
      [null, 'recovery.approve', ['p_owner']],
      [null, 'account.manage', ['p_admin']],
      [null, 'installation.manage', ['p_admin']],
      [null, 'audit.read', ['p_admin']],
      ['p_tide', 'team.manage', ['p_lead']],
      ['p_tide', 'membership.review', ['p_lead']],
      ['p_tide', 'membership.read_self', ['p_member', 'p_lead']],
      ['p_tide', 'access.request', ['p_member', 'p_lead']],
      ['p_tide', 'project.rename', ['p_owner', 'p_lead']],
      ['p_private', 'project.rename', ['p_owner']],
      ['p_tide', 'admin.assign', []],
      [null, 'project.rename', []],
      ['p_tide', 'code.read', []],
      ['p_tide', null, []],
    ];
    for (const [project, action, roles] of actions) {
      for (const actor of actors) {
        assert.equal(await can(actor, project, action), roles.includes(actor), [project, actor, action].join('/'));
      }
    }

    for (const actor of ['p_admin','p_member','p_agent','p_service','p_external','unknown',null]) {
      assert.equal(await rename(actor, 'p_tide', 22), 'denied');
    }
    for (const project of ['p_private', 'p_foreign', 'unknown', null]) {
      assert.equal(await rename('p_lead', project, 22), 'denied');
    }
    assert.equal(await rename('p_owner', 'p_foreign', 22, 'p_other'), 'denied');
    assert.equal(await rename('p_owner', 'p_foreign', 22), 'denied');
    assert.equal(await rename('p_owner', 'p_tide', 22), 'conflict');

    for (const update of [
      "UPDATE psina.studios SET status='disabled', version=2 WHERE id='p_main'",
      "UPDATE psina.projects SET status='archived', version=2 WHERE id='p_tide'",
      "UPDATE psina.principals SET status='blocked', version=2 WHERE id='p_lead'",
      "UPDATE psina.memberships SET status='revoked', version=2 WHERE id='p_m3'",
      "UPDATE psina.memberships SET starts_at=clock_timestamp()+interval '1 hour', version=2 WHERE id='p_m3'",
      "UPDATE psina.memberships SET ends_at=clock_timestamp(), version=2 WHERE id='p_m3'",
    ]) {
      await query('SAVEPOINT before_status');
      await query(update);
      assert.equal(await rename('p_lead', 'p_tide'), 'denied');
      await query('ROLLBACK TO before_status');
      await query('RELEASE before_status');
    }

    await query(`
      UPDATE psina.memberships SET status='revoked', version=2 WHERE id='p_m3';
      INSERT INTO psina.memberships (id,studio_id,principal_id,project_id,role)
        VALUES ('p_transfer','p_main','p_member','p_tide','lead');
    `);
    assert.equal(await rename('p_lead', 'p_tide'), 'denied');
    assert.equal(await rename('p_member', 'p_tide'), 'ok');
    assert.equal(await rename('p_owner', 'p_tide'), 'conflict');
    assert.equal(await rename('p_owner', 'p_tide', 2), 'ok');
  } finally {
    await query('ROLLBACK');
  }
}

// Committed fixtures must be visible to two sessions. Only use in the disposable lab.
async function race({ admin, migrator, connect, migratorPassword }) {
  const prefix = 'p_' + randomUUID();
  await migrator.query(`
    BEGIN;
    INSERT INTO psina.studios (id,name) VALUES ('${prefix}','Race');
    INSERT INTO psina.projects (studio_id,id,name) VALUES ('${prefix}','${prefix}_p','Original');
    INSERT INTO psina.principals (studio_id,id,display_name) VALUES
      ('${prefix}','${prefix}_o','Owner'),('${prefix}','${prefix}_l','Lead');
    INSERT INTO psina.memberships (id,studio_id,principal_id,project_id,role) VALUES
      ('${prefix}_a','${prefix}','${prefix}_o',NULL,'owner'),
      ('${prefix}_b','${prefix}','${prefix}_l','${prefix}_p','lead');
    COMMIT;
  `);
  const second = await connect('psina_migrator', migratorPassword);
  const project = prefix + '_p';
  let pending;
  let open = false;
  try {
    await migrator.query('BEGIN');
    open = true;
    const first = await migrator.query(change, [prefix, prefix + '_o', project, 'First', 1]);
    assert.equal(first.rows[0].result, 'ok');
    pending = Promise.allSettled([second.query(change, [prefix, prefix + '_l', project, 'Second', 1])]);
    // Verify actual lock contention instead of relying on the scheduler.
    const deadline = Date.now() + 5000;
    while (true) {
      const probe = await admin.query('SELECT $1::integer = ANY(pg_blocking_pids($2)) AS waiting',
        [migrator.processID, second.processID]);
      if (probe.rows[0].waiting) break;
      assert(Date.now() < deadline, 'second writer did not wait for the first');
      await sleep(20);
    }
    await migrator.query('COMMIT');
    open = false;
    const [outcome] = await pending;
    if (outcome.status === 'rejected') throw outcome.reason;
    assert.equal(outcome.value.rows[0].result, 'conflict');
    const result = await migrator.query('SELECT name,version FROM psina.projects WHERE id=$1', [project]);
    assert.deepEqual(result.rows, [{ name: 'First', version: '2' }]);
  } finally {
    if (open) await migrator.query('ROLLBACK');
    await pending;
    await second.end();
  }
}

export async function testPolicy(clients) {
  await roles(clients);
  await race(clients);
  console.log(JSON.stringify({ policy: 'ok', crossStudio: 'denied', blockedWriter: true,
    outcomes: ['ok', 'conflict'], finalVersion: 2 }));
}
