// A05. All identities log in over HTTPS. Directory setup uses the T051 application
// role. The disposable lab supplies the adapter catalogue and product receipts.
import assert from 'node:assert/strict';
import { withAccounts } from './account-lab.mjs';
import { enroll } from './external-setup.mjs';

function rule(product, object_type, object_id, operation) {
  return Object.freeze({product, installation_id:product, object_type, object_id, operation, days:95});
}

export const artist3d = Object.freeze({
  read:rule('lode', 'path', 'assets', 'path.read'),
  write:rule('lode', 'path', 'assets', 'path.write'),
  summary:rule('shnir', 'summary', 'summary', 'summary.read'),
  tasks:rule('potaskuha', 'team', 'env', 'team.tasks')
});

async function directory({db, owner, north}) {
  const change = async (call, params) => {
    const {rows} = await db.app.query('SELECT psina.' + call + ' AS changed', params);
    assert.equal(rows[0].changed, true, call);
  };
  await change("create_project($1,'tide','Tide')", [owner.id]);
  await change("create_project($1,'north','North')", [owner.id]);
  await change("create_team($1,'tide','env','Environment')", [owner.id]);
  await change("create_team($1,'tide','qa','Quality')", [owner.id]);
  await change("create_team($1,'north','polar','Polar')", [owner.id]);
  await change("change_project_owner($1,'north',$2,'transfer',1)", [owner.id,north.id]);
}

async function catalogue({db, owner, artist, product, north}) {
  const sql = (text, args) => db.migrator.query(text, args);
  for (const id of ['lode','shnir','potaskuha']) {
    await sql(`
      INSERT INTO psina.installations(id,studio_id,product,adapter_version,credential_ref,status)
      VALUES ($1,'tide',$1,'a05-fixture','fixture-' || $1,'active')`, [id]);
    await sql('INSERT INTO psina.product_owners(installation_id,principal_id) VALUES ($1,$2)', [id, product.id]);
    for (const project of ['tide','north']) {
      const map = id + '-' + project;
      await sql(`
        INSERT INTO psina.project_maps(id,studio_id,installation_id,project_id,local_id,status)
        VALUES ($1,'tide',$2,$3,$4,'active')`, [map, id, project, 'local-' + map]);
    }
    for (const person of [owner, artist, product, north]) {
      const link = id + '-' + person.login;
      await sql(`
        INSERT INTO psina.links(id,studio_id,installation_id,principal_id,local_id,status)
        VALUES ($1,'tide',$2,$3,$4,'active')`, [link, id, person.id, 'local-' + link]);
    }
  }
  for (const project of ['tide','north']) {
    for (const [name, target] of Object.entries(artist3d)) {
      if (project === 'north' && target === artist3d.tasks) continue;
      const role = name === 'tasks' ? null : name;
      await sql(`
        INSERT INTO psina.access_targets(installation_id,project_id,object_type,object_id,operation,local_role)
        VALUES ($1,$2,$3,$4,$5,$6)`,
      [target.installation_id, project, target.object_type, target.object_id, target.operation, role]);
    }
  }
}

export function withAccess(test) {
  return withAccounts(async lab => {
    lab.owner = await enroll(lab, null, 'owner');
    for (const name of ['artist','product','north','successor']) lab[name] = await enroll(lab, lab.owner, name);
    assert.equal(new Set([lab.owner,lab.artist,lab.product,lab.north,lab.successor].map(p => p.id)).size, 5);
    await directory(lab);
    await catalogue(lab);
    return test(lab);
  });
}

export async function access(actor, action, params = {}) {
  const response = await actor.client.post('access', {action, ...params});
  assert.equal(response.status, 200, actor.login + ' ' + action);
  return response.body;
}

export async function adapterResult(lab, request, status) {
  const {rows} = await lab.db.migrator.query('SELECT psina.product_result($1,$2,$3) AS receipt',
    [request.id, request.version, status]);
  const receipt = rows[0].receipt;
  assert.ok(receipt?.id === request.id && receipt.version > request.version, 'Adapter receipt');
  assert.equal(receipt.status, status);
  return receipt;
}

export async function confirmRequest(lab, request, {lead = lab.owner, author = lead} = {}) {
  let current = request;
  for (const [actor, action] of [[author,'submit'], [lead,'lead'], [lab.product,'owner']]) {
    const next = await access(actor, action, {id:current.id, expected:current.version});
    assert.ok(next.id === current.id && next.version > current.version, action);
    current = next;
  }
  return adapterResult(lab, current, 'confirmed');
}

export async function threeMonths(lab) {
  const {rows} = await lab.db.migrator.query("SELECT clock_timestamp() + interval '3 months' AS deadline");
  return rows[0].deadline.toISOString();
}

export async function grantArtist(lab, {
  project = 'tide', teams = ['env','qa'], rules = [artist3d.read], profile = 'artist3d', deadline
} = {}) {
  const lead = project === 'north' ? lab.north : lab.owner;
  const {version} = await access(lead, 'publish', {project, profile, expected:0, rules});
  assert.equal(version, 1);
  const expires = deadline ?? await threeMonths(lab);
  const batch = await access(lead, 'draft', {project, profile, version, subject:lab.artist.id, teams, expires});
  assert.ok(batch.batch_id && batch.requests.length === new Set(rules.map(r => r.installation_id)).size);
  const requests = [];
  for (const request of batch.requests) requests.push(await confirmRequest(lab, request, {lead}));
  return {batch_id:batch.batch_id, requests, expires};
}
