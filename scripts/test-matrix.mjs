// T055: compare the service, database and export for the same principal and filters.
import assert from 'node:assert/strict';
import {access, grantArtist, withAccess} from './access-lab.mjs';

const empty = {memberships:[], requests:[], rights:[], count:0};
const rows = m => [...m.memberships, ...m.requests, ...m.rights];

async function matrix(db, id, {project=null, subject=null, search=null} = {}) {
  const {rows:[result]} = await db.query(
    'SELECT psina.access_matrix($1,$2,$3,$4) AS card, psina.access_export($1,$2,$3,$4) AS download',
    [id,project,subject,search]);
  assert.deepEqual(result.download, result.card);
  assert.equal(result.card.count, rows(result.card).length);
  return result.card;
}

await withAccess(async lab => {
  const {db,owner,artist,product,north,successor} = lab;
  const {app,migrator} = db;
  async function read(actor, filters = {}) {
    const expected = await matrix(app, actor.id, filters);
    for (const action of ['matrix','export']) {
      assert.deepEqual(await access(actor,action,filters), expected, actor.login + ' ' + action);
    }
    return expected;
  }
  for (const table of ['memberships','access_requests','access_grants']) {
    await assert.rejects(app.query('SELECT * FROM psina.' + table), {code:'42501'});
  }
  for (const role of ['psina_dispatch','psina_auditor']) {
    for (const fn of ['access_matrix','access_export']) {
      const {rows:[{allowed}]} = await migrator.query(
        "SELECT has_function_privilege($1,$2,'EXECUTE') AS allowed",
        [role,'psina.' + fn + '(text,text,text,text)']);
      assert.equal(allowed,false);
    }
  }
  assert.deepEqual(await matrix(app, null),empty);
  assert.deepEqual(await matrix(app,'missing'),empty);
  for (const action of ['matrix','export']) {
    const spoof = await artist.client.post('access',{action,actor:owner.id});
    assert.equal(spoof.status,403);
  }

  const tide = await grantArtist(lab);
  const before = await read(owner);
  const card = await read(owner,{subject:artist.id});
  assert.deepEqual(card.memberships.map(m => m.team_id).sort(), ['env','qa']);
  assert.equal(card.requests.length,1);
  assert.equal(card.rights.length,2);
  const [request] = card.requests;
  assert.equal(request.id,tide.requests[0].id);
  assert.equal(request.version,tide.requests[0].version);
  assert.equal(request.status,'confirmed');
  assert.equal(request.batch_id,tide.batch_id);
  assert.equal('preview' in request,false);
  assert.equal(request.targets[0].operation,'path.read');
  assert.equal(request.decisions[0].outcome,'draft');
  assert.equal(request.decisions.at(-1).version,request.version);
  assert.equal(request.decisions.at(-1).outcome,'confirmed');
  assert.ok(request.decisions.some(d => d.actor_id===product.id));
  for (const right of card.rights) {
    assert.equal(right.principal_id,artist.id);
    assert.equal(right.project_id,'tide');
    assert.equal(right.installation_id,'lode');
    assert.equal(right.product,'lode');
    assert.equal(right.object_type,'path');
    assert.equal(right.object_id,'assets');
    assert.equal(right.operation,'path.read');
    assert.equal(right.profile_id,'artist3d');
    assert.equal(right.profile_version,1);
    assert.equal(right.request_id,request.id);
    assert.equal(right.request_version,request.version);
    assert.equal(right.lead_id,owner.id);
    assert.equal(right.owner_id,product.id);
    assert.ok(Date.parse(right.ends_at)>Date.parse(right.starts_at));
    const member = card.memberships.find(m => m.id===right.membership_id);
    assert.equal(right.basis,'team:' + member.team_id);
  }
  assert.equal(new Set(card.rights.map(r => r.membership_id)).size,2);
  assert.equal((await read(owner,{search:'PATH.READ'})).rights.length,2);
  assert.deepEqual(await read(owner,{search:'fixture-lode'}),empty);
  assert.deepEqual(await read(owner,{search:'%'}),empty);
  assert.deepEqual(await read(product),empty);
  assert.deepEqual(await read(successor),empty);

  // A second project has the same person, profile and operation. Adding a
  // private team there must leave even unfiltered counts in Tide unchanged.
  const polar = await grantArtist(lab,{project:'north',teams:['polar']});
  assert.deepEqual(await read(owner),before);
  assert.deepEqual(await read(owner,{project:'north'}),empty);
  assert.deepEqual(await read(owner,{search:'polar'}),empty);
  assert.deepEqual(await read(owner,{search:polar.requests[0].id}),empty);
  assert.deepEqual(await read(north,{project:'tide'}),empty);
  assert.deepEqual(await read(north,{search:'Environment'}),empty);
  assert.deepEqual(await read(artist,{subject:owner.id}),empty);
  const mine = await read(artist);
  assert.equal(mine.rights.length,3);
  assert.ok(rows(mine).every(r => r.principal_id===artist.id));
  assert.deepEqual(await read(artist,{project:'tide'}),card);
  assert.ok(rows(await read(north)).every(r => r.project_id==='north'));
  assert.equal((await read(north,{search:'POLAR'})).rights.length,1);

  // A normal app session cannot advance the decision clock via a custom GUC.
  await app.query('BEGIN');
  try {
    await app.query("SELECT set_config('psina.test_time','2100-01-01T00:00:00Z',true)");
    assert.deepEqual(await matrix(app,owner.id),before);
  } finally { await app.query('ROLLBACK'); }
  await migrator.query('BEGIN');
  try {
    await migrator.query("SELECT set_config('psina.test_time',$1,true)",[tide.expires]);
    const expired = await matrix(migrator,owner.id,{subject:artist.id});
    assert.deepEqual(expired.rights,[]);
    assert.equal(expired.requests[0].status,'expired');
    assert.equal(expired.requests[0].stored_status,'confirmed');
    assert.equal(expired.requests[0].version,request.version);
  } finally { await migrator.query('ROLLBACK'); }

  // Remove just one basis. The historical membership stays explainable to
  // the lead while only the surviving grant counts as a live right.
  const removed = await app.query("SELECT psina.remove_team_member($1,'env',$2) AS ok",[owner.id,artist.id]);
  assert.equal(removed.rows[0].ok,true);
  const after = await read(owner,{subject:artist.id});
  assert.equal(after.memberships.find(m => m.team_id==='env').status,'revoked');
  assert.deepEqual(after.rights.map(r => r.basis),['team:qa']);
  assert.equal(after.rights[0].request_version,request.version);
  assert.equal((await read(artist,{project:'north'})).rights.length,1);

  // The target may inspect their own draft before membership. Leading North
  // still gives no visibility into someone else's request in Tide.
  const pending = await access(owner,'draft',{
    subject:north.id, project:'tide', profile:'artist3d', version:1,
    teams:['qa'], expires:tide.expires
  });
  const mineOnly = await read(north,{project:'tide'});
  assert.equal(mineOnly.count,1);
  assert.equal(mineOnly.requests[0].id,pending.requests[0].id);
  assert.equal(mineOnly.requests[0].status,'draft');
  assert.deepEqual(await read(north,{subject:artist.id,project:'tide'}),empty);
  await app.query("SELECT psina.change_team($1,'qa','Тестировщики',1)",[owner.id]);
  assert.equal((await read(owner,{search:'тЕсТиР'})).rights.length,1);

  // The end boundary of a lead role is exclusive, including on an export.
  await migrator.query('BEGIN');
  try {
    await migrator.query(`INSERT INTO psina.memberships
      (id,studio_id,principal_id,project_id,role,starts_at,ends_at)
      VALUES ('temporary','tide',$1,'tide','lead','2099-12-01T00:00:00Z','2100-01-01T00:00:00Z')`,
      [successor.id]);
    await migrator.query("SELECT set_config('psina.test_time','2099-12-31T23:59:59Z',true)");
    assert.ok((await matrix(migrator,successor.id,{subject:artist.id})).count>0);
    await migrator.query("SELECT set_config('psina.test_time','2100-01-01T00:00:00Z',true)");
    assert.deepEqual(await matrix(migrator,successor.id),empty);
  } finally { await migrator.query('ROLLBACK'); }
  await migrator.query("UPDATE psina.sessions SET mfa=clock_timestamp()-interval '6 minutes' WHERE principal_id=$1",
    [owner.id]);
  assert.ok((await access(owner,'matrix')).count>0);
  assert.equal((await owner.client.post('access',{action:'export'})).status,403);
  console.log('T055: two projects, scoped cards/search/count/export, grant evidence, expiry and independent bases passed');
});
