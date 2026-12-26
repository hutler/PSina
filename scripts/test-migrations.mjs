import assert from 'node:assert/strict';

// Called after version 002, on a fresh lab database. No fixtures survive the test.
export async function testMigrations({ app, migrator }) {
  const tables = ['studios', 'principals', 'projects', 'memberships', 'identities',
    'installations', 'links', 'project_maps'];
  const { rows } = await app.query(`
    SELECT tablename, tableowner FROM pg_catalog.pg_tables
    WHERE schemaname = 'psina' AND tablename = ANY ($1::text[]) ORDER BY tablename COLLATE "C"
  `, [tables]);
  assert.deepEqual(rows.map(row => row.tablename), [...tables].sort());
  assert(rows.every(row => row.tableowner === 'psina_migrator'));
  for (const table of tables) {
    await assert.rejects(app.query('SELECT * FROM psina.' + table), { code: '42501' });
    await assert.rejects(app.query('DELETE FROM psina.' + table), { code: '42501' });
  }
  await assert.rejects(app.query("UPDATE psina.projects SET name = 'forbidden'"), { code: '42501' });

  const run = text => migrator.query(text);
  async function reject(text, code = '23514') {
    await run('SAVEPOINT negative_test');
    await assert.rejects(run(text), { code });
    await run('ROLLBACK TO negative_test');
    await run('RELEASE negative_test');
  }
  await run('BEGIN');
  try {
    await run(`
      INSERT INTO psina.studios (id,name) VALUES ('m_studio','Main'),('m_other','Other');
      INSERT INTO psina.principals (studio_id,id,display_name) VALUES
        ('m_studio','m_person','A'),('m_studio','m_second','B'),('m_other','m_outside','A');
      INSERT INTO psina.projects (studio_id,id,name) VALUES
        ('m_studio','m_project','Tide'),('m_other','m_outside_project','Tide');
      INSERT INTO psina.principals (studio_id,id,display_name,kind,owner_id)
        VALUES ('m_studio','m_agent','Agent','agent','m_person');
      INSERT INTO psina.memberships (id,studio_id,principal_id,project_id,role)
        VALUES ('m_member','m_studio','m_person','m_project','lead');
      INSERT INTO psina.identities (id,studio_id,principal_id,issuer,subject) VALUES
        ('m_upper','m_studio','m_person','https://id.test','User'),
        ('m_lower','m_studio','m_second','https://id.test','user');
      INSERT INTO psina.installations (id,studio_id,product,adapter_version,credential_ref) VALUES
        ('m_first','m_studio','lode','1','ref1'),('m_next','m_studio','lode','1','ref2');
      INSERT INTO psina.links (id,studio_id,installation_id,principal_id,local_id,status) VALUES
        ('m_link','m_studio','m_first','m_person','42','active'),
        ('m_next_link','m_studio','m_next','m_person','42','active');
      INSERT INTO psina.project_maps (id,studio_id,installation_id,project_id,local_id)
        VALUES ('m_map','m_studio','m_first','m_project','10');
    `);

    await reject("INSERT INTO psina.studios (id,name) VALUES ('bad id','Test')");
    await reject("UPDATE psina.studios SET id='m_changed', version=2 WHERE id='m_studio'");
    await reject("UPDATE psina.projects SET name='stale' WHERE id='m_project'");
    await reject("UPDATE psina.projects SET version=9007199254740992 WHERE id='m_project'");
    await reject("UPDATE psina.principals SET id='other', version=2 WHERE id='m_second'");
    await reject("UPDATE psina.principals SET kind='service', version=2 WHERE id='m_agent'");
    await reject("UPDATE psina.principals SET owner_id='m_agent', version=2 WHERE id='m_agent'", '23503');
    await reject("UPDATE psina.principals SET owner_id='m_outside', version=2 WHERE id='m_agent'", '23503');
    await reject("UPDATE psina.identities SET principal_id='m_second', version=2 WHERE id='m_upper'");
    await reject("UPDATE psina.links SET principal_id='m_second', version=2 WHERE id='m_link'");
    await reject("UPDATE psina.memberships SET ends_at=starts_at, version=2 WHERE id='m_member'");
    await reject(`INSERT INTO psina.memberships (id,studio_id,principal_id,project_id,role)
      VALUES ('m_bad','m_studio','m_person','m_outside_project','member')`, '23503');
    await reject(`INSERT INTO psina.memberships (id,studio_id,principal_id,project_id,role)
      VALUES ('m_bad','m_studio','m_person','m_project','owner')`);
    await reject(`INSERT INTO psina.links (id,studio_id,installation_id,principal_id,local_id,status)
      VALUES ('m_extra','m_studio','m_first','m_person','43','active')`, '23505');

    await run(`
      UPDATE psina.studios SET name='Renamed',version=2 WHERE id='m_studio';
      UPDATE psina.principals SET status='blocked',version=2 WHERE id='m_person';
    `);
    await reject("UPDATE psina.principals SET epoch=1,version=3 WHERE id='m_person'");
    await run(`
      UPDATE psina.links SET status='revoked',version=2 WHERE id='m_link';
      UPDATE psina.identities SET status='revoked',version=2 WHERE id='m_upper';
      UPDATE psina.principals SET status='retired',version=3 WHERE id='m_person';
    `);
    await reject("DELETE FROM psina.principals WHERE id='m_person'");
    await reject('TRUNCATE psina.principals CASCADE');
    await reject("UPDATE psina.principals SET status='active',version=4 WHERE id='m_person'");
    await reject(`INSERT INTO psina.principals (id,studio_id,display_name)
      VALUES ('m_person','m_other','Reassigned')`, '23505');
    await reject(`INSERT INTO psina.identities (id,studio_id,principal_id,issuer,subject)
      VALUES ('m_new','m_studio','m_second','https://id.test','User')`, '23505');
    await reject(`INSERT INTO psina.links (id,studio_id,installation_id,principal_id,local_id)
      VALUES ('m_reassigned','m_studio','m_first','m_second','42')`, '23505');
    assert.deepEqual((await run("SELECT status,epoch,version FROM psina.principals WHERE id='m_person'")).rows,
      [{ status: 'retired', epoch: '3', version: '3' }]);
  } finally {
    await run('ROLLBACK');
  }
}
