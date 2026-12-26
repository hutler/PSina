import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { withAccounts } from './account-lab.mjs';

// Prove actual lock contention. Neither a timer nor a promise race alone
// guarantees the second writer reached the open transaction.
async function compete(admin, first, second, beforeCommit, waitingStatement) {
  let pending;
  let open = false;
  try {
    await first.query('BEGIN');
    open = true;
    await beforeCommit();
    pending = Promise.allSettled([second.query(waitingStatement)]);
    const deadline = Date.now() + 5000;
    for (;;) {
      const probe = await admin.query('SELECT $1::integer=ANY(pg_blocking_pids($2)) AS waiting',
        [first.processID, second.processID]);
      if (probe.rows[0].waiting) break;
      assert(Date.now() < deadline, 'missing lock contention');
      await sleep(20);
    }
    await first.query('COMMIT');
    open = false;
    const [result] = await pending;
    if (result.status === 'rejected') throw result.reason;
    return result.value;
  } finally {
    if (open) await first.query('ROLLBACK');
    await pending;
    await second.end();
  }
}

await withAccounts(async ({db}) => {
  const {admin, app, migrator} = db;
  const query = sql => migrator.query(sql);
  const check = async (call, expected=true) => {
    const {rows} = await app.query('SELECT psina.' + call + ' AS result');
    assert.equal(rows[0].result, expected, call);
  };
  const groups = async who => (await app.query(
    'SELECT psina.active_teams($1) AS id', [who])).rows.map(row => row.id);
  const owners = async project => (await migrator.query(`
    SELECT principal_id FROM psina.memberships WHERE project_id=$1 AND role='lead'
      AND basis='project_owner' AND status='active' ORDER BY principal_id`,
  [project])).rows.map(row => row.principal_id);
  const artistAccess = async () => (await query(`
    SELECT psina.authorized('studio','artist','one','access.request') AS allowed`)).rows[0].allowed;

  await query(`
    INSERT INTO psina.studios(id,name) VALUES ('studio','North'),('other','South');
    INSERT INTO psina.principals(id,studio_id,display_name) VALUES
      ('owner','studio','Owner'),('other_owner','studio','Lead'),
      ('artist','studio','Artist'),('outsider','other','Outside');
    INSERT INTO psina.principals(id,studio_id,display_name,status)
        VALUES ('waiting','studio','Pending','pending');
    INSERT INTO psina.memberships(id,studio_id,principal_id,role)
        VALUES ('studio_owner','studio','owner','owner');
  `);
  for (const sql of ['SELECT * FROM psina.teams','DELETE FROM psina.team_members',
    "SELECT psina.project_owner('artist','one')"]) {
    await assert.rejects(app.query(sql), {code:'42501'});
  }
  await check("create_project('artist','one','Tide')",false);
  await check("create_project('owner','one','Tide')");
  await check("create_project('owner','two','Tide')");
  await check("create_project('owner','one','Reused')",false);
  assert.deepEqual((await query("SELECT id FROM psina.projects WHERE name='Tide' ORDER BY id")).rows,
    [{id:'one'},{id:'two'}]);
  await check("create_team('artist','one','env','Environment')",false);
  await check("create_team('owner','one','env','Environment')");
  await check("create_team('owner','one','fx','FX')");
  await check("create_team('owner','two','lighting','Lighting')");
  for (const who of ['owner','outsider','waiting']) {
    await check(`add_team_member('owner','env','${who}',NULL)`,false);
  }
  await check("add_team_member('artist','env','other_owner',NULL)",false);
  await check("add_team_member('owner','env','artist',clock_timestamp())",false);
  for (const team of ['env','fx','lighting']) {
    await check(`add_team_member('owner','${team}','artist',clock_timestamp()+interval '3 months')`);
  }
  await check("add_team_member('owner','env','artist',NULL)",false);
  const rename = await app.query(`SELECT psina.rename_project(
    'studio','owner','one','Renamed',1,gen_random_uuid(),gen_random_uuid()) AS item`);
  assert.equal(rename.rows[0].item.result,'ok');
  await check("change_team('owner','env','Landscapes',1)");
  await check("change_team('owner','env','Stale',1)",false);
  assert.deepEqual(await groups('artist'),['env','fx','lighting']);
  assert.deepEqual(await groups('outsider'),[]);
  await assert.rejects(query("UPDATE psina.teams SET project_id='two',version=3 WHERE id='env'"),
    {code:'23514'});
  await check("remove_team_member('owner','env','artist')");
  assert.deepEqual(await groups('artist'),['fx','lighting']);
  assert.equal(await artistAccess(),true);
  // Move both bounds into the past without a wall-clock sleep or cleanup job.
  await query(`UPDATE psina.team_members SET starts_at=statement_timestamp()-interval '1 hour',
    ends_at=statement_timestamp(),version=version+1 WHERE team_id='fx'`);
  assert.deepEqual(await groups('artist'),['lighting']);
  assert.equal(await artistAccess(),false);
  await check("add_team_member('owner','fx','artist',NULL)");
  await check("add_team_member('owner','env','artist',NULL)");
  await check("change_team('owner','env',NULL,2)");
  await check("add_team_member('owner','env','artist',NULL)",false);
  assert.deepEqual(await groups('artist'),['fx','lighting']);

  await check("change_project_owner('artist','one','artist','add',2)",false);
  await check("change_project_owner('owner','one','outsider','add',2)",false);
  await check("change_project_owner('owner','one','owner','remove',2)",false);
  await check("change_project_owner('owner','one','other_owner','add',2)");
  const second = await db.connect('psina_app',db.appPassword);
  const result = await compete(admin,app,second,
    () => check("change_project_owner('owner','one','owner','remove',3)"),
    "SELECT psina.change_project_owner('other_owner','one','other_owner','remove',3) AS removed");
  assert.equal(result.rows[0].removed,false);
  assert.deepEqual(await owners('one'),['other_owner']);
  await check("change_project_owner('other_owner','one','other_owner','remove',4)",false);
  await assert.rejects(query(`UPDATE psina.principals SET status='blocked',version=version+1
    WHERE id='other_owner'`), {code:'23514'});
  await check("archive_project('owner','one',4)",false);
  await check("change_project_owner('other_owner','one','owner','transfer',4)");
  assert.deepEqual(await owners('one'),['owner']);
  await check("archive_project('owner','one',4)",false);

  // The pending grant must re-check the project after the archive commits.
  const writer = await db.connect('psina_app',db.appPassword);
  const race = await compete(admin,app,writer,() => check("archive_project('owner','one',5)"),
    "SELECT psina.add_team_member('owner','fx','other_owner',NULL) AS joined");
  assert.equal(race.rows[0].joined,false);
  await check("create_team('owner','one','new','New')",false);
  await check("change_project_owner('owner','one','other_owner','add',6)",false);
  await assert.rejects(query(`INSERT INTO psina.memberships(id,studio_id,principal_id,project_id,role)
      VALUES ('manual','studio','artist','one','member')`),{code:'23503'});
  assert.equal(await artistAccess(),false);
  assert.deepEqual(await groups('artist'),['lighting']);
  assert.deepEqual(await owners('two'),['owner']);
  await query(`UPDATE psina.principals SET status='blocked',version=version+1 WHERE id='artist';
    UPDATE psina.principals SET status='active',version=version+1 WHERE id='artist'`);
  assert.deepEqual(await groups('artist'),[]);
  assert.equal((await query("SELECT * FROM psina.auth_events WHERE action='project.archive'")).rowCount,1);

  // This route touches distinct principal and membership rows, without
  // locking the project via change_project_owner. Its guard must serialize too.
  await check("change_project_owner('owner','two','other_owner','add',1)");
  const blocker = await db.connect('psina_migrator',db.migratorPassword);
  await assert.rejects(compete(admin,migrator,blocker,
    () => query("UPDATE psina.principals SET status='blocked',version=version+1 WHERE id='other_owner'"),
    "UPDATE psina.principals SET status='blocked',version=version+1 WHERE id='owner'"),
  {code:'23514'});
  await query("UPDATE psina.principals SET status='active',version=version+1 WHERE id='other_owner'");
  assert.deepEqual(await owners('two'),['owner']);
  console.log(JSON.stringify({directory:'ok', ownerRace:'one remaining', blockedLastOwner:false,
    grantAfterArchive:false,
    expiredTeam:false, otherProjectPreserved:true}));
});
