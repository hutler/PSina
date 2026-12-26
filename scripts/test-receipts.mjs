import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

// All DDL in this file runs only inside the private, disposable PostgreSQL cluster.
const call = async (client, command) => {
  const { studio, actor, project, name, version, key, request } = command;
  return (await client.query('SELECT psina.rename_project($1,$2,$3,$4,$5,$6,$7) AS answer',
    [studio,actor,project,name,version,key,request])).rows[0].answer;
};

const name = 'Synthetic sensitive title';
const original = { studio:'tide-studio', actor:'first', project:'tide', name, version:1,
  key:randomUUID(), request:randomUUID() };

export async function testReceipts(db) {
  const {app,migrator} = db;
  await migrator.query(`
    INSERT INTO psina.studios(id,name) VALUES ('tide-studio','Tide'),('north-studio','North');
    INSERT INTO psina.projects(id,studio_id,name) VALUES ('tide','tide-studio','Initial'),
      ('other','tide-studio','Other'),('north','north-studio','Private');
    INSERT INTO psina.principals(id,studio_id,display_name) VALUES
      ('first','tide-studio','Synthetic Person'),('second','tide-studio','Second'),
      ('third','tide-studio','Third'),('outside','north-studio','Outside');
    INSERT INTO psina.memberships(id,studio_id,principal_id,project_id,role) VALUES
      ('owner','tide-studio','first',NULL,'owner'),
      ('lead','tide-studio','second','tide','lead'),
      ('member','tide-studio','third','tide','member'),
      ('outside-owner','north-studio','outside',NULL,'owner');
  `);
  await assert.rejects(app.query('SELECT * FROM psina.receipts'),{code:'42501'});

  // Raise after the domain write and audit insertion, immediately before enqueue.
  await migrator.query(`
    CREATE FUNCTION psina.lab_abort() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF EXISTS (SELECT 1 FROM psina.audit_log WHERE audit_id=NEW.audit_id AND outcome='applied')
         AND (SELECT version FROM psina.projects WHERE id='tide')=2 THEN
         RAISE EXCEPTION 'lab fault' USING ERRCODE='P9001';
      END IF;
      RAISE EXCEPTION 'wrong injection point';
    END;
    $$;
    CREATE TRIGGER lab_fault BEFORE INSERT ON psina.outbox
      FOR EACH ROW EXECUTE FUNCTION psina.lab_abort();
  `);
  await assert.rejects(call(app,original),{code:'P9001'});
  await migrator.query('DROP TRIGGER lab_fault ON psina.outbox; DROP FUNCTION psina.lab_abort()');
  const snapshot = async client => (await client.query(`
    SELECT version::int,
      (SELECT count(*)::int FROM psina.audit_log WHERE project_id='tide' AND outcome='applied') AS effects,
      (SELECT count(*)::int FROM psina.receipts WHERE project_id='tide') AS receipts,
      (SELECT count(*)::int FROM psina.outbox JOIN psina.audit_log USING (audit_id) WHERE project_id='tide') AS events
    FROM psina.projects WHERE id='tide'`)).rows[0];
  const rolledBack = await snapshot(migrator);
  assert.deepEqual(rolledBack,{version:1,effects:0,receipts:0,events:0});

  // Keep the first response only as the test oracle. The retry has no response data.
  const first = await call(app,original);
  assert.equal(first.result,'ok');
  assert.equal(first.version,2);
  assert.equal(first.request_id,original.request);
  const reopened = await db.restart();
  const again = await call(reopened.app, {...original,request:randomUUID()});
  assert.deepEqual(again,first);
  const event = (await reopened.admin.query('SELECT psina.take_event() AS message')).rows[0].message;
  assert.equal(event.event_id,first.event_id);
  assert.equal(event.decision_id,first.decision_id);
  assert.equal(event.request_id,first.request_id);
  assert.equal(event.version,2);
  assert.equal((await reopened.admin.query('SELECT psina.ack_event($1,$2) AS ok',
    [event.event_id,event.lease_id])).rows[0].ok,true);

  for (const [change,reason] of [
    [{name:'Different'},'idempotency_mismatch'], [{project:'other'},'idempotency_mismatch'],
    [{actor:'second'},'forbidden'], [{actor:'third'},'forbidden'],
    [{actor:'outside'},'forbidden'], [{project:'north'},'forbidden'],
    [{project:'missing'},'forbidden'], [{key:randomUUID(),name:''},'invalid_input']
  ]) {
    const reply = await call(reopened.app,{...original,...change,request:randomUUID()});
    assert.equal(reply.reason,reason);
    assert.equal(reply.result,reason==='idempotency_mismatch'?'conflict':'denied');
    assert.deepEqual(Object.keys(reply).sort(),['decision_id','reason','request_id','result']);
  }
  assert.deepEqual(await snapshot(reopened.migrator),{version:2,effects:1,receipts:1,events:1});

  const rival = await reopened.connect('psina_app',reopened.appPassword);
  const commands = ['first','second'].map(actor=>({...original,actor,version:2,
    name:'Synthetic '+actor,request:randomUUID(),key:randomUUID()}));
  const results = await Promise.all([call(reopened.app,commands[0]),call(rival,commands[1])]);
  assert.deepEqual(results.map(r=>r.result).sort(),['conflict','ok']);
  assert.equal(results.find(r=>r.result==='conflict').reason,'stale_version');
  const winner = results.findIndex(r=>r.result==='ok');
  assert.equal(results[winner].version,3);
  assert.deepEqual(await snapshot(reopened.migrator),{version:3,effects:2,receipts:2,events:2});

  const simultaneous = {...original,version:3,key:randomUUID(),request:randomUUID()};
  const [a,b] = await Promise.all([call(reopened.app,simultaneous),call(rival,simultaneous)]);
  assert.equal(a.result,'ok');
  assert.deepEqual(a,b);
  await reopened.migrator.query("UPDATE psina.memberships SET status='revoked',version=2 WHERE id='owner'");
  assert.equal((await call(reopened.app,simultaneous)).result,'denied');
  const final = await snapshot(reopened.migrator);
  assert.deepEqual(final,{version:4,effects:3,receipts:3,events:3});

  const audit = (await reopened.migrator.query(`
    SELECT * FROM psina.audit_log WHERE studio_id IN ('tide-studio','north-studio')`)).rows;
  assert(audit.some(entry => entry.actor_id===commands[winner].actor &&
    entry.request_id===commands[winner].request && entry.outcome==='applied'));
  assert(audit.some(entry => entry.outcome==='replayed' && entry.decision_id===first.decision_id));
  assert.doesNotMatch(JSON.stringify([audit,event,first]),/Synthetic|password|token|@/i);
  assert(!JSON.stringify(audit).includes(reopened.appPassword));
  console.log(JSON.stringify({rolledBack,replayedAfterRestart:true, concurrent:['ok','conflict'],
    decision:first.decision_id, event:first.event_id, sameKeyOneEffect:true,
    otherActorDenied:true, final, auditRedacted:true}));
  return reopened;
}
