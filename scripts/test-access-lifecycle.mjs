import assert from 'node:assert/strict';
import {withAccess, access, artist3d, grantArtist, confirmRequest, adapterResult} from './access-lab.mjs';

const key = r => ({id:r.id, expected:r.version});
async function denied(actor, action, fields) {
  const response = await actor.client.post('access', {action, ...fields});
  assert.equal(response.status, 403, action);
  assert.deepEqual(response.body, {error:'denied'});
}

await withAccess(async lab => {
  const {db, owner, artist, product, north} = lab;
  const {read, write, summary} = artist3d;
  const project = 'tide', subject = artist.id, profile = 'artist3d';
  const sql = (query, values) => db.migrator.query(query,values);
  const card = () => access(owner, 'matrix', {project, subject});
  const rights = async () => (await card()).rights.map(r=>r.basis+'/'+r.operation).sort();
  // An elapsed interval can still be marked active until it is replaced.
  // Confirm both installations in reverse order. Neither receipt should
  // cause the cleanup of the old interval to cancel the other request.
  const added=await db.app.query(
    "SELECT psina.add_team_member($1,'qa',$2,clock_timestamp()+interval '500 milliseconds') AS ok",
    [owner.id,subject]);
  assert.ok(added.rows[0].ok);
  const old=await sql("SELECT id FROM psina.team_members WHERE team_id='qa' AND principal_id=$1",[subject]);
  assert.equal(old.rowCount,1);
  await sql('SELECT pg_sleep(0.55)');
  await access(owner,'publish',{project,profile:'renew',expected:0,rules:[read,summary]});
  const renewal=await access(owner,'draft',{project,profile:'renew',version:1,subject,
    teams:['qa'],expires:new Date(Date.now()+86400000).toISOString()});
  assert.equal(renewal.requests.length,2);
  for(const request of renewal.requests.reverse()) await confirmRequest(lab,request);
  const renewed=(await card()).rights;
  assert.equal(renewed.length,2);
  assert.ok(renewed.every(r=>r.membership_id && r.membership_id!==old.rows[0].id));
  assert.equal(new Set(renewed.map(r=>r.membership_id)).size,1);
  await db.app.query("SELECT psina.remove_team_member($1,'qa',$2)",[owner.id,subject]);
  assert.deepEqual(await rights(),[]);
  const {expires} = await grantArtist(lab,{teams:['env']});
  const fields = {subject, project, profile, teams:[], version:1, expires};
  const draft = async (actor=owner, updates={}) =>
    (await access(actor, 'draft', {...fields,...updates})).requests[0];
  const decide = (actor,action,r) => access(actor,action,key(r));
  const prepare = async r => {
    const submitted = await decide(owner,'submit',r);
    const reviewed = await decide(owner,'lead',submitted);
    return decide(product,'owner',reviewed);
  };

  // Employee requests must not create memberships in other teams or allow
  // a caller to supply the server's authenticated actor.
  await denied(artist,'draft',{...fields,teams:['qa']});
  await denied(artist,'draft',{...fields,teams:['polar']});
  await denied(artist,'draft',{...fields,subject:north.id});
  await denied(artist,'draft',{...fields,actor:owner.id});
  await denied(artist,'draft',{...fields,expires:'yesterday'});
  const request = await draft(artist,{teams:['env']});
  const review = await decide(artist,'submit',request);
  await denied(artist,'lead',key(review));
  assert.equal((await decide(owner,'deny',review)).status,'denied');
  await denied(owner,'lead',{id:review.id,expected:review.version+1});
  assert.equal((await decide(artist,'cancel',await draft(artist))).status,'cancelled');

  // Concurrent decisions from independent sessions may only change one revision.
  const second = lab.client();
  assert.equal((await second.post('login',{login:owner.login,password:owner.password,code:owner.codes[0]})).status,200);
  const race = await decide(owner,'submit',await draft());
  const attempts = await Promise.all([owner.client,second].map(c=>c.post('access',{action:'lead',...key(race)})));
  assert.deepEqual(attempts.map(r=>r.status).sort(),[200,403]);
  const winner = attempts.find(r=>r.status===200).body;
  assert.equal((await access(product,'inbox')).requests.filter(r=>r.id===race.id).length,1);
  assert.equal((await access(north,'inbox')).requests.length,0);
  const applying = await decide(product,'owner',winner);
  const unknown = await adapterResult(lab,applying,'unknown');
  assert.deepEqual(await rights(),['team:env/path.read']);
  await denied(owner,'owner',key(unknown));
  const direct = await adapterResult(lab,unknown,'confirmed');
  assert.deepEqual(await rights(),['direct/path.read','team:env/path.read']);

  // A new snapshot is inert until its own exact preview and separate consents.
  const version = (await access(owner,'publish',{project,profile,expected:1,rules:[write]})).version;
  const revision = await draft(owner,{version});
  assert.equal(revision.preview.removed[0].operation,'path.read');
  assert.equal(revision.preview.added[0].operation,'path.write');
  const next = await confirmRequest(lab,revision);
  assert.deepEqual(await rights(),['direct/path.write','team:env/path.read']);
  assert.equal((await card()).requests.find(r=>r.id===direct.id).status,'revoked');
  const revoking = await decide(owner,'revoke',next);
  assert.deepEqual(await rights(),['team:env/path.read']);
  await adapterResult(lab,revoking,'revoked');
  assert(!(await card()).memberships.some(m=>m.basis==='direct' && m.status==='active'));

  // Partial support also covers missing links. A later link cannot reuse
  // the old preview. No assignment is issued to the unlinked installation.
  await sql("UPDATE psina.links SET status='disabled',version=version+1 WHERE principal_id=$1 AND installation_id='shnir'",[subject]);
  await access(owner,'publish',{project,profile:'mixed',expected:0,rules:[read,summary]});
  const mixed = await access(owner,'draft',{...fields,profile:'mixed'});
  const missing = mixed.requests.find(r=>r.installation_id==='shnir');
  assert.equal(missing.preview.link_id,null);
  await denied(owner,'submit',key(missing));
  await confirmRequest(lab,mixed.requests.find(r=>r.installation_id==='lode'));
  await sql("UPDATE psina.links SET status='active',version=version+1 WHERE principal_id=$1 AND installation_id='shnir'",[subject]);
  await denied(owner,'submit',key(missing));
  assert.deepEqual(await rights(),['direct/path.read','team:env/path.read']);

  // Test stale responses after a role changed and was restored verbatim.
  const late = await prepare(await draft(owner,{version}));
  for (const role of ['narrow','write']) {
    await sql("UPDATE psina.access_targets SET local_role=$1 WHERE project_id='tide' AND operation='path.write'",[role]);
  }
  await assert.rejects(sql("SELECT psina.product_result($1,$2,'confirmed')",[late.id,late.version]),{code:'P0001'});
  assert.deepEqual(await rights(),['direct/path.read','team:env/path.read']);
  const pending = await prepare(await draft(owner,{version,teams:['env']}));
  const change = async expression => {
    const q = await db.app.query('SELECT psina.'+expression+' AS ok',[owner.id,subject]);
    assert(q.rows[0].ok);
  };
  await change("remove_team_member($1,'env',$2)");
  await change("add_team_member($1,'env',$2,NULL)");
  await assert.rejects(sql("SELECT psina.product_result($1,$2,'confirmed')",[pending.id,pending.version]),{code:'P0001'});
  assert.deepEqual(await rights(),['direct/path.read']);

  // Independent transaction-local clock also exercises the rule's own deadline.
  await access(owner,'publish',{project,profile:'short',expected:0,rules:[{...write,days:1}]});
  const short = await confirmRequest(lab,await draft(owner,{profile:'short',teams:['env']}));
  const cutoff = (await card()).rights.find(r=>r.request_id===short.id).ends_at;
  assert(Date.parse(cutoff)<Date.parse(expires));
  await sql('BEGIN');
  try {
    await sql("SELECT set_config('psina.test_time',$1,true)",[cutoff]);
    const snapshot = (await sql("SELECT psina.access_matrix($1,'tide',$2,NULL) AS card",[owner.id,subject])).rows[0].card;
    assert.deepEqual(snapshot.rights.map(r=>r.operation),['path.read']);
  } finally { await sql('ROLLBACK'); }
  assert.deepEqual(await rights(),['direct/path.read','team:env/path.write']);
  for (const status of ['blocked','active']) {
    await sql('UPDATE psina.principals SET status=$2,version=version+1 WHERE id=$1',[subject,status]);
    assert.deepEqual(await rights(),[]);
    await denied(artist,'matrix',{});
  }
  await change("add_team_member($1,'env',$2,NULL)");
  assert.deepEqual(await rights(),[]);
  const trace = (await sql('SELECT decision_id,outcome FROM psina.access_decisions WHERE request_id=$1 ORDER BY version',[race.id])).rows;
  assert.deepEqual(trace.map(r=>r.outcome),['draft','review','review','applying','unknown','confirmed','revoked']);
  console.log(JSON.stringify({lifecycle:true,employeeRequest:true,concurrent:[200,403],partial:true,
    unknownClosed:true,shortRule:true,restoredGrants:0,decisions:trace.map(r=>r.decision_id)}));
});
