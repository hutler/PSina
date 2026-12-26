import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

// Exercise grants using separate database roles. The test administrator may SET ROLE.
export async function testAudit({admin, app, migrator}) {
  for (const sql of [
    'SELECT * FROM psina.audit_log', 'DELETE FROM psina.audit_log',
    "UPDATE psina.audit_log SET outcome='denied'", 'TRUNCATE psina.audit_log',
    'SELECT * FROM psina.outbox','SELECT psina.take_event()',
    'INSERT INTO psina.audit_log DEFAULT VALUES', 'SET ROLE psina_dispatch','SET ROLE psina_auditor'
  ]) await assert.rejects(app.query(sql),{code:'42501'});

  await migrator.query(`
    INSERT INTO psina.studios(id,name) VALUES ('audit','Test');
    INSERT INTO psina.principals(id,studio_id,display_name) VALUES ('audit-owner','audit','Private Person');
    INSERT INTO psina.projects(id,studio_id,name) VALUES ('audit-game','audit','Confidential');
  `);
  const request = randomUUID();
  const write = async () => {
    await migrator.query('BEGIN');
    await migrator.query("UPDATE psina.projects SET name='Private Name',version=version+1 WHERE id='audit-game'");
    const {rows:[row]} = await migrator.query(`INSERT INTO psina.audit_log
        (studio_id,actor_id,executor_id,project_id,request_id,decision_id,operation,outcome,reason,object_version)
        VALUES ('audit','audit-owner','audit-owner','audit-game',$1,gen_random_uuid(),'project.rename','applied','ok',2)
        RETURNING audit_id`,[request]);
    await migrator.query('INSERT INTO psina.outbox(audit_id) VALUES ($1)',[row.audit_id]);
  };
  const take = async () => (await admin.query('SELECT psina.take_event() AS item')).rows[0].item;
  const ack = async item => (await admin.query('SELECT psina.ack_event($1,$2) AS ok',
    [item.event_id,item.lease_id])).rows[0].ok;
  await admin.query('SET ROLE psina_dispatch');
  try {
    await write();
    assert.equal(await take(),null);
    await migrator.query('ROLLBACK');
    assert.equal(await take(),null);
    assert.equal((await migrator.query("SELECT version FROM psina.projects WHERE id='audit-game'")).rows[0].version,'1');
    await write();
    await migrator.query('COMMIT');
    const first = await take();
    assert.equal(first.request_id,request);
    assert.equal(await take(),null);
    await migrator.query("UPDATE psina.outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE event_id=$1",
      [first.event_id]);
    const next = await take();
    assert.equal(first.event_id,next.event_id);
    assert.notEqual(first.lease_id,next.lease_id);
    assert.equal(await ack(first),false);
    assert.equal(await ack(next),true);
    assert.equal(await take(),null);
    await assert.rejects(admin.query('SELECT * FROM psina.audit_log'),{code:'42501'});
    await admin.query('SET ROLE psina_auditor');
    const history=await admin.query('SELECT * FROM psina.audit_log WHERE request_id=$1',[request]);
    assert.equal(history.rowCount,1);
    assert.equal(history.rows[0].actor_id,'audit-owner');
    assert.doesNotMatch(JSON.stringify([first,history.rows]),/Private|Confidential|password|token/i);
    await assert.rejects(admin.query('DELETE FROM psina.audit_log'),{code:'42501'});
    console.log(JSON.stringify({rollback:'clean', auditRows:1, redeliverySameId:true, staleAck:false}));
  } finally { await admin.query('RESET ROLE'); }
}
