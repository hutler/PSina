import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { withAccounts } from './account-lab.mjs';

const publishSQL = 'SELECT psina.publish_profile($1,$2,$3,$4,$5) AS result';
const read = {product:'lode', installation_id:'lode-a', object_type:'path',
  object_id:'env', operation:'path.read', days:30};
const write = {...read, operation:'path.write'};
const other = {...read, installation_id:'lode-b'};

async function concurrentPublication(db,first,holdLock,expected,rules) {
  const next = await db.connect('psina_app',db.appPassword);
  let pending;
  let open = false;
  try {
    await first.query('BEGIN');
    open = true;
    await holdLock();
    pending = Promise.allSettled([next.query(publishSQL,
      ['owner','tide','developer',expected,JSON.stringify(rules)])]);
    const deadline = Date.now()+5000;
    for (;;) {
      const probe = await db.admin.query('SELECT $1::integer=ANY(pg_blocking_pids($2)) AS waiting',
        [first.processID,next.processID]);
      if (probe.rows[0].waiting) break;
      assert(Date.now()<deadline, 'second publisher never waited for the conflicting transaction');
      await sleep(20);
    }
    await first.query('COMMIT');
    open = false;
    const [result] = await pending;
    if (result.status==='rejected') throw result.reason;
    assert.equal(result.value.rows[0].result,null);
  } finally {
    if (open) await first.query('ROLLBACK');
    await pending;
    await next.end();
  }
}

await withAccounts(async ({db}) => {
  const {app,migrator} = db;
  const value = async (text,args) => (await app.query(text,args)).rows[0].result;
  const publish = (rules,expected=0,actor='owner',profile='developer',project='tide') =>
    value(publishSQL,[actor,project,profile,expected,JSON.stringify(rules)]);
  const catalog = (actor='artist',project='tide') =>
    value('SELECT psina.profile_catalog($1,$2) AS result',[actor,project]);
  const preview = (from,to,actor='artist') =>
    value("SELECT psina.preview_profile($1,'tide','developer',$2,$3) AS result",[actor,from,to]);

  await migrator.query(`
    INSERT INTO psina.studios(id,name) VALUES ('studio','North');
    INSERT INTO psina.principals(id,studio_id,display_name) VALUES
        ('owner','studio','Owner'),('artist','studio','Artist'),('another','studio','Other');
    INSERT INTO psina.memberships(id,studio_id,principal_id,role)
        VALUES ('owner-role','studio','owner','owner');
    SELECT psina.create_project('owner','tide','Tide');
    SELECT psina.create_project('owner','lake','Lake');
    SELECT psina.create_team('owner','tide','env','Environment');
    SELECT psina.add_team_member('owner','env','artist',NULL);
    SELECT psina.create_team('owner','lake','lake-env','Environment');
    SELECT psina.add_team_member('owner','lake-env','another',NULL);
    INSERT INTO psina.installations(id,studio_id,product,adapter_version,credential_ref,status)
      SELECT id,'studio',product,'v1','lab',status FROM (VALUES
        ('lode-a','lode','active'),('lode-b','lode','active'),('lode-off','lode','disabled'),
        ('sm','smelter','active'),('sh','shnir','active'),('pt','potaskuha','active')
      ) AS i(id,product,status);
    INSERT INTO psina.project_maps(id,studio_id,installation_id,project_id,local_id,status)
      SELECT 'map-'||id,'studio',id,'tide','local','active' FROM psina.installations;
  `);

  for (const sql of ['SELECT * FROM psina.profile_rules','DELETE FROM psina.profile_versions',
    "SELECT psina.profile_payload('tide','developer',1)"]) {
    await assert.rejects(app.query(sql), {code:'42501'});
  }
  const initial = await catalog();
  assert.deepEqual(initial.versions,[]);
  assert.deepEqual(initial.templates.map(t=>t.profile_id),['developer','artist3d','qa','contractor']);
  assert.equal(await catalog('another'),null);
  assert.equal(await catalog('artist','lake'),null);
  assert.equal(await publish([read],0,'artist'),null);
  assert.equal(await publish([read],0,'owner','developer','lake'),null);
  assert.equal(await publish([read],0,'owner','bad/id'),null);

  for (const invalid of [null,{},[],[null],[1],initial.templates[0].rules,
    [read,read],[read,{...read,days:20}],[{...read,days:'30'}],[{...read,days:0}],
    [{...read,days:3651}],[{...read,days:1.5}],[{...read,days:null}],[{...read,days:undefined}],
    [{...read,object_id:'Content/Environment'}],[{...read,object_id:17}],
    [{...read,operation:'summary.read'}],[{...read,operation:'raw.read'}],
    [{...read,object_type:'revision'}],[{...read,installation_id:'sm'}],
    [{...read,installation_id:'lode-off'}],[{...read,extra:'unknown'}],
    Array.from({length:65},(_,i)=>({...read,object_id:'obj-'+i}))]) {
    assert.equal(await publish(invalid),null,JSON.stringify(invalid));
  }
  assert.deepEqual((await catalog()).versions,[]);

  // The competing first writer must re-read the head after obtaining the lock.
  await concurrentPublication(db,app,async () => {
    assert.equal(await publish([read,other]),'1');
  },0,[write]);
  assert.equal(await publish([write],0),null);
  assert.deepEqual(await preview(0,1),{added:[read,other],removed:[],unchanged:[]});
  assert.equal(await preview(0,2),null);
  assert.equal(await preview(0,1,'another'),null);
  assert.equal(await publish([read,write],1),'2');
  assert.deepEqual(await preview(1,2),{added:[write],removed:[other],unchanged:[read]});
  const longer = {...write,days:3650};
  assert.equal(await publish([longer,read],2),'3');
  assert.deepEqual(await preview(2,3),{added:[longer],removed:[write],unchanged:[read]});

  // The existing consumer's exact key still resolves to its original rules.
  const snapshot = (await catalog()).versions;
  assert.deepEqual(snapshot.map(row=>row.version),[3,2,1]);
  assert.deepEqual(snapshot.find(v=>v.profile_id==='developer' && v.version===1),
    {profile_id:'developer',version:1,author_id:'owner',rules:[read,other]});
  for (const sql of [
    'UPDATE psina.profile_rules SET days=10',
    'DELETE FROM psina.profile_rules',
    'TRUNCATE psina.profile_versions CASCADE',
    "UPDATE psina.profile_versions SET author_id='artist'",
    "INSERT INTO psina.profile_rules VALUES ('tide','developer',1,'lode','lode-a','path','new','path.read',30)"
  ]) await assert.rejects(migrator.query(sql),{code:'23514'});

  const ids = {lode:'lode-a',shnir:'sh',smelter:'sm',potaskuha:'pt'};
  for (const template of initial.templates) {
    const rules = template.rules.map(r=>({...r,installation_id:ids[r.product],object_id:'obj'}));
    assert.equal(await publish(rules,0,'owner','custom-'+template.profile_id),'1');
  }
  assert.equal(await publish([{...read,object_type:'revision',operation:'shelf.propose'}],
    0,'owner','shelf'),'1');
  assert.equal(await publish(Array.from({length:64},(_,i)=>({...read,object_id:'obj-'+i})),
    0,'owner','full'),'1');

  await concurrentPublication(db,migrator,() => migrator.query(
    "UPDATE psina.project_maps SET status='disabled',version=version+1 WHERE id='map-lode-b'"
  ),3,[other]);
  assert.equal(await preview(0,1),null);
  assert.deepEqual(await preview(1,2),{added:[write],removed:[other],unchanged:[read]});
  assert.deepEqual((await catalog()).versions.filter(row=>row.profile_id==='developer'),snapshot);
  await migrator.query(`INSERT INTO psina.project_maps(id,studio_id,installation_id,project_id,local_id,status)
    VALUES ('ambiguous','studio','lode-a','tide','local-2','active')`);
  assert.equal(await publish([read],3),null);
  assert.equal(await preview(2,3),null);
  await migrator.query("UPDATE psina.project_maps SET status='revoked',version=2 WHERE id='ambiguous'");
  assert.equal(await value("SELECT psina.remove_team_member('owner','env','artist') AS result"),true);
  assert.equal(await catalog(),null);
  assert.equal(await preview(2,3),null);
  assert.equal(await value("SELECT psina.archive_project('owner','tide',1) AS result"),true);
  assert.equal(await publish([read],3),null);
  assert.equal(await catalog('owner'),null);
  assert.equal((await migrator.query("SELECT * FROM psina.auth_events WHERE action='profile.publish'")).rowCount,9);
  console.log(JSON.stringify({profiles:'ok',templates:4,versions:[1,2,3],firstWriterWins:true,
    inactiveMapping:'denied',fixedSnapshot:true}));
});
