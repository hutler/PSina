// A05. Five independent HTTPS clients and disposable PostgreSQL. Only the
// product receipts stand in for adapters, which get their transport in M06.
import assert from 'node:assert/strict';
import { access, adapterResult, artist3d, grantArtist, threeMonths, withAccess } from './access-lab.mjs';

const project = 'tide', profile = 'artist3d';
const pair = {project, profile};
const key = r => ({id:r.id, expected:r.version});
const operations = entries => entries.map(r => r.operation).sort();
const scope = r => [r.project_id, r.installation_id, r.operation, r.basis].join('/');

async function denied(actor, action, params) {
  const result = await actor.client.post('access', {action, ...params});
  assert.equal(result.status, 403, actor.login + ' ' + action);
  assert.deepEqual(result.body, {error:'denied'});
}

async function atTime({db, artist}, instant) {
  const {migrator} = db;
  await migrator.query('BEGIN');
  try {
    await migrator.query("SELECT set_config('psina.test_time',$1,true)", [instant]);
    const {rows} = await migrator.query('SELECT psina.access_matrix($1,NULL,NULL,NULL) AS snapshot', [artist.id]);
    return rows[0].snapshot;
  } finally { await migrator.query('ROLLBACK'); }
}

function evidence(phase, matrix, expected) {
  const rights = matrix.rights.map(scope).sort();
  assert.deepEqual(rights, expected.slice().sort(), phase);
  const rows = matrix.rights.map(r => ({
    right:scope(r), until:r.ends_at, request:r.request_id, version:r.request_version,
    profile:r.profile_id, revision:r.profile_version
  }));
  console.log(JSON.stringify({phase, rights:rows}));
}

await withAccess(async lab => {
  const {db, owner, artist, product, north, successor} = lab;
  const {read, write, summary, tasks} = artist3d;
  const subject = artist.id;
  const matrix = () => access(artist, 'matrix', {subject});
  const app = async (call, params) => (await db.app.query('SELECT psina.' + call + ' AS changed', params)).rows[0].changed;

  // Publishing a version never enrolls anybody. The artist is an active
  // account, while the separate new hire has not redeemed the invitation.
  assert.equal((await owner.client.post('invite', {login:'newhire'})).status, 200);
  assert.equal((await owner.client.post('invite', {login:artist.login})).status, 403);
  const accounts = await db.migrator.query(
    "SELECT principal_id FROM psina.local_accounts WHERE login IN ('artist','newhire')");
  assert.deepEqual(accounts.rows, [{principal_id:subject}]);
  const catalog = await access(owner, 'catalog', {project});
  assert.deepEqual(catalog.templates.map(row => row.profile_id).sort(), ['artist3d','contractor','developer','qa']);
  const publish = { ...pair, expected:0, rules:[read, summary, tasks] };
  await denied(north, 'publish', publish);
  assert.equal((await access(owner, 'publish', publish)).version, 1);
  await denied(owner, 'publish', publish);
  const expires = await threeMonths(lab);
  const draft = {...pair, version:1, subject, teams:['env','qa'], expires};
  await denied(owner, 'draft', {...draft, expires:'2000-01-01T00:00:00Z'});
  await denied(owner, 'draft', {...draft, subject:'newhire'});
  await denied(owner, 'draft', {...draft, subject:successor.id}); // active, but no product link
  await denied(owner, 'draft', {...draft, teams:['polar']});
  await denied(artist, 'draft', draft); // not yet a project member
  const batch = await access(owner, 'draft', draft);
  const requests = Object.fromEntries(batch.requests.map(r => [r.installation_id,r]));
  assert.deepEqual(Object.keys(requests).sort(), ['lode','potaskuha','shnir']);
  assert.ok(batch.requests.every(r => r.status === 'draft' && r.batch_id === batch.batch_id));
  assert.deepEqual(operations(requests.lode.preview.added), ['path.read']);
  assert.deepEqual(operations(requests.shnir.preview.added), ['summary.read']);
  assert.equal(requests.potaskuha.preview.supported, false);
  assert.equal(requests.potaskuha.preview.added[0].local_role, null);
  const unsupported = await access(owner, 'submit', key(requests.potaskuha));
  assert.equal(unsupported.status, 'unsupported');
  await denied(owner, 'lead', key(unsupported));
  await assert.rejects(adapterResult(lab, unsupported, 'confirmed'), {code:'P0001'});
  const pending = [];
  for (const item of [requests.lode, requests.shnir]) {
    const submitted = await access(owner, 'submit', key(item));
    assert.equal(submitted.status, 'review');
    await denied(product, 'owner', key(submitted)); // no lead approval yet
    await denied(owner, 'lead', key(item)); // stale request version
    await denied(north, 'lead', key(submitted));
    await denied(artist, 'lead', key(submitted));
    const reviewed = await access(owner, 'lead', key(submitted));
    await denied(owner, 'owner', key(reviewed));
    const applying = await access(product, 'owner', key(reviewed));
    assert.equal(applying.status, 'applying');
    pending.push(applying);
  }
  assert.equal((await matrix()).rights.length, 0, 'No access before product acknowledgement');
  await assert.rejects(db.app.query("SELECT psina.product_result($1,$2,'confirmed')",
    [pending[0].id, pending[0].version]), {code:'42501'});
  const confirmed = new Map();
  for (const entry of pending) {
    const receipt = await adapterResult(lab, entry, 'confirmed');
    assert.deepEqual(await adapterResult(lab, entry, 'confirmed'), receipt);
    confirmed.set(receipt.id, receipt);
  }
  // Give North its own explicit deadline, independent of clock precision and month-end rounding.
  const deadline = new Date(Date.parse(expires) + 86400000).toISOString();
  const other = await grantArtist(lab, {project:'north', teams:['polar'], deadline});
  confirmed.set(other.requests[0].id, other.requests[0]);
  assert.ok(Date.parse(other.expires) > Date.parse(expires));
  const before = await matrix();
  const polar = 'north/lode/path.read/team:polar';
  const env = ['tide/lode/path.read/team:env','tide/shnir/summary.read/team:env'];
  const qa = ['tide/lode/path.read/team:qa','tide/shnir/summary.read/team:qa'];
  evidence('before', before, [...env, ...qa, polar]);
  for (const r of before.rights) {
    assert.equal(r.principal_id, subject);
    assert.equal(r.lead_id, r.project_id === project ? owner.id : north.id);
    assert.equal(r.owner_id, product.id);
    assert.equal(r.request_version, confirmed.get(r.request_id).version);
    assert.equal(r.profile_version, 1);
    assert.equal(Date.parse(r.ends_at), Date.parse(r.project_id === project ? expires : other.expires));
  }

  // A lead can request a change for themself but cannot approve the increase.
  const self = await access(owner, 'draft', {...draft, subject:owner.id, teams:[]});
  const mine = await access(owner, 'submit', key(self.requests.find(r => r.installation_id === 'lode')));
  await denied(owner, 'lead', key(mine));
  const ownProduct = await access(owner, 'draft', {...draft, subject:product.id, teams:[]});
  const proposed = await access(owner, 'submit', key(ownProduct.requests.find(r => r.installation_id === 'lode')));
  const accepted = await access(owner, 'lead', key(proposed));
  await denied(product, 'owner', key(accepted));

  // Freeze an employee's existing request, then publish the new profile.
  const stale = await access(artist, 'draft', draft);
  const rules = [write, summary, tasks];
  assert.equal((await access(owner, 'publish', {...pair, expected:1, rules})).version, 2);
  const diff = await access(owner, 'preview', {...pair, old:1, version:2});
  assert.deepEqual(operations(diff.added), ['path.write']);
  assert.deepEqual(operations(diff.removed), ['path.read']);
  assert.deepEqual(operations(diff.unchanged), ['summary.read','team.tasks']);
  await denied(artist, 'submit', key(stale.requests.find(r => r.installation_id === 'lode')));
  await denied(owner, 'draft', draft);
  const revised = await access(owner, 'draft', {...draft, version:2});
  const preview = id => revised.requests.find(r => r.installation_id === id).preview;
  assert.deepEqual(operations(preview('lode').added), ['path.write']);
  assert.deepEqual(operations(preview('lode').removed), ['path.read']);
  assert.deepEqual(operations(preview('shnir').unchanged), ['summary.read']);
  assert.deepEqual((await matrix()).rights, before.rights, 'Publication and preview cannot update live grants');

  // Evaluate the exact half-open boundary without executing a cleanup job.
  const justBefore = new Date(Date.parse(expires) - 1).toISOString();
  assert.deepEqual((await atTime(lab, justBefore)).rights, before.rights);
  const boundary = await atTime(lab, expires);
  evidence('atExpiry', boundary, [polar]);
  const expired = boundary.requests.filter(r => pending.some(p => p.id === r.id));
  assert.equal(expired.length, pending.length);
  assert.ok(expired.every(r => r.status === 'expired' && r.stored_status === 'confirmed'));
  assert.deepEqual((await matrix()).rights, before.rights, 'Test clock is transaction local');

  assert.equal(await app("remove_team_member($1,'env',$2)", [owner.id,subject]), true);
  const after = await matrix();
  evidence('afterTeamRemoval', after, [...qa, polar]);
  assert.deepEqual(after.rights, before.rights.filter(r => r.basis !== 'team:env'));
  await denied(north, 'exclude', {project, subject});
  assert.equal((await access(owner, 'exclude', {project, subject})).ok, true);
  const left = await matrix();
  evidence('afterProjectExit', left, [polar]);
  assert.deepEqual(left.rights, before.rights.filter(r => r.project_id === 'north'));
  assert.equal(left.memberships.filter(m => m.project_id === project && m.status === 'active').length, 0);
  for (const item of pending) {
    const request = left.requests.find(r => r.id === item.id);
    assert.equal(request.status, 'revoking');
    await adapterResult(lab, request, 'revoked');
  }
  assert.equal((await access(owner, 'matrix', {project,subject})).rights.length, 0);
  assert.equal((await access(north, 'matrix', {project:'north',subject})).rights.length, 1);

  // The last lead must transfer the project. Its history remains visible to the successor.
  const version = (await db.migrator.query("SELECT version FROM psina.projects WHERE id='tide'")).rows[0].version;
  await denied(owner, 'exclude', {project, subject:owner.id});
  assert.equal(await app("change_project_owner($1,'tide',$1,'remove',$2)", [owner.id,version]), false);
  assert.equal(await app("change_project_owner($1,'tide',$2,'transfer',$3)", [owner.id,successor.id,version]), true);
  await denied(owner, 'publish', {...pair, expected:2, rules});
  const audit = await access(successor, 'matrix', {project,subject});
  for (const item of pending) {
    assert.equal(audit.requests.find(r => r.id === item.id).status, 'revoked');
    const {rows} = await db.migrator.query(
      'SELECT version::int,actor_id,outcome FROM psina.access_decisions WHERE request_id=$1 ORDER BY version', [item.id]);
    assert.deepEqual(rows.map(r => r.version), [1,2,3,4,5,6,7]);
    assert.deepEqual(rows.map(r => r.outcome), ['draft','review','review','applying','confirmed','revoking','revoked']);
    assert.deepEqual(rows.map(r => r.actor_id), [owner.id, owner.id, owner.id, product.id, null, owner.id, null]);
  }
  console.log(JSON.stringify({months:3, adapters:'simulated', unsupported:'potaskuha', consentRequired:true,
    staleDenied:true, selfApprovalDenied:true, ownerTransfer:true, projectHistory:true}));
});
