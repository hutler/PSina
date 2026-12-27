// T171. Database-only regression fixture for an empty withPostgres lab.
// Products and TLS are simulated here, the policy and delivery SQL are real.
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const sha = data => createHash('sha256').update(data).digest('hex');
const projects = { tide: 'anna', north: 'north-lead' };
const rules = [
  ['lode', 'path', 'assets', 'path.read'],
  ['potaskuha', 'team', 'env', 'team.tasks'],
  ['shnir', 'summary', 'report', 'summary.read'],
  ['smelter', 'channel', 'qa', 'channel.package'],
].map(([product, object_type, object_id, operation]) => ({
  product, installation_id: product + '-a', object_type, object_id, operation, days: 2,
}));

async function transaction(client, fn) {
  await client.query('BEGIN');
  try {
    await client.query('SET LOCAL search_path=pg_catalog,pg_temp');
    const result = await fn();
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  }
}

// Match the deployed migrator's digest, owner, ACL and transaction boundary.
// Never install the migration under test, and never reuse an existing ledger.
export async function install037(client) {
  const directory = new URL('../../migrations/', import.meta.url);
  const names = readdirSync(directory);
  await transaction(client, async () => {
    await client.query(`
      SELECT pg_advisory_xact_lock(1347635534,1);
      CREATE TABLE psina.schema_migrations(
        version integer PRIMARY KEY CHECK(version>0), checksum text NOT NULL,
        installed_at timestamptz NOT NULL DEFAULT clock_timestamp()
      );
      REVOKE ALL ON psina.schema_migrations FROM PUBLIC,psina_app;
      GRANT SELECT ON psina.schema_migrations TO psina_app;
      ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    `);
    for (let version = 1; version <= 37; version++) {
      const prefix = String(version).padStart(3, '0') + '_';
      const files = names.filter(name => name.startsWith(prefix) && name.endsWith('.sql'));
      assert.equal(files.length, 1, prefix);
      const sql = readFileSync(new URL(files[0], directory), 'utf8').replaceAll('\r\n', '\n');
      await client.query(sql);
      await client.query('INSERT INTO psina.schema_migrations(version,checksum) VALUES($1,$2)',
        [version, sha(sql)]);
    }
  });
}

async function value(client, expression, args) {
  const { rows } = await client.query('SELECT ' + expression + ' AS result', args);
  return rows[0].result;
}

function peer(client, installation) {
  const fingerprint = sha('fixture:' + installation);
  const rpc = (action, data = {}) => value(client, 'psina.adapter_rpc($1,$2,$3,NULL)',
    [installation, fingerprint, { action, schema_version: 1, ...data }]);
  const manage = async (action, data) => {
    const response = await value(client, "psina.manage_adapter('owner',$1,$2)",
      [installation, { action, installation, ...data }]);
    assert.equal(response?.ok, true, action);
  };
  const admin = async (action, data) => {
    const response = await value(client, "psina.adapter_admin('owner',$1)",
      [{ action, installation, ...data }]);
    assert.equal(response?.ok, true, action);
  };
  async function sync() {
    // Each applied receipt queues a new authoritative snapshot.
    for (let round = 0; round < 4; round++) {
      const { event_id, sequence, generation, pending } = await rpc('snapshot');
      if (event_id === null) {
        assert.equal(pending.length, 0);
        return;
      }
      const results = pending.map(({ action, request_id, version }) => {
        assert.equal(action, 'apply');
        return { request_id, version, outcome: 'confirmed' };
      });
      assert.equal((await rpc('ack', { event_id, sequence, generation, results })).ok, true);
    }
    throw new Error('Unsettled stream ' + installation);
  }
  return { admin, fingerprint, manage, rpc, sync };
}

async function register(client, rule) {
  const { product, installation_id: installation, object_type, object_id, operation } = rule;
  const { admin, fingerprint, manage, rpc, sync } = peer(client, installation);
  await admin('register', { product, fingerprint, owner: 'approver', adapter_version: '1.0',
    contract_version: 1, capability_version: 1 });
  for (const project of Object.keys(projects)) {
    await admin('map', { project, local_project: 'local-' + project,
      targets: [{ object_type, object_id, operation, local_role: product + '-' + project }] });
  }
  // Existing local account links, with the same local ID in different installations.
  const accounts = [['dual', '42'], ['anna', '41']];
  if (product === 'lode') accounts.push(['ilya', '43']);
  for (const [subject, local] of accounts) {
    await client.query(`INSERT INTO psina.links(id,studio_id,installation_id,principal_id,local_id,status)
      VALUES($1,'surf',$2,$3,$4,'active')`, [installation + '-' + subject, installation, subject, local]);
  }
  const base = 'https://' + product + '.invalid';
  await client.query(`INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri,secret_hash,logout_uri)
    VALUES($1,'web',$2,$3,$4)`, [installation, base + '/callback', randomBytes(32), base + '/logout']);
  await manage('bind-client', { client_id: installation });
  const users = accounts.map(([, local]) => local);
  for (const mode of ['pilot', 'managed']) {
    const inventory_id = randomUUID();
    const authorship = [product + '/tide/asset:41', product + '/north/asset:42'];
    assert.equal((await rpc('inventory', { inventory_id, users, sessions: [], keys: [],
      exceptions: [], authorship, recovery_verified: true })).ok, true);
    await manage('mode', { inventory_id, mode, pilot: mode === 'pilot' ? users : [], confirm: true });
    await sync();
  }
}

async function issue(client, project, subject, profile, desired) {
  const lead = projects[project];
  const version = await value(client, 'psina.publish_profile($1,$2,$3,0,$4)',
    [lead, project, profile, JSON.stringify(desired)]);
  assert.equal(Number(version), 1);
  const { requests } = await value(client,
    "psina.draft_access($1,$2,$3,$4,1,'{}',clock_timestamp()+interval '1 day')",
    [lead, subject, project, profile]);
  assert.equal(requests.length, desired.length);
  for (let request of requests) {
    for (const [actor, action] of [[lead, 'submit'], [lead, 'lead'], ['approver', 'owner']]) {
      request = await value(client, 'psina.decide_access($1,$2,$3,$4)',
        [actor, request.id, request.version, action]);
    }
    assert.equal(request.status, 'applying');
    await peer(client, request.installation_id).sync();
  }
  return requests;
}

export async function seedBaseline(client) {
  return transaction(client, async () => {
    await client.query(readFileSync(new URL('baseline.sql', import.meta.url), 'utf8'));
    for (const rule of rules) await register(client, rule);
    for (const project of Object.keys(projects)) await issue(client, project, 'dual', 'artist', rules);
    const [target] = await issue(client, 'tide', 'ilya', 'tester', [rules[0]]);
    const { rows: [current] } = await client.query(
      'SELECT version,status FROM psina.access_requests WHERE id=$1', [target.id]);
    assert.equal(current.status, 'confirmed');
    const revoked = await value(client, "psina.decide_access('anna',$1,$2,'revoke')",
      [target.id, current.version]);
    assert.equal(revoked.status, 'revoking');
    const { rpc } = peer(client, target.installation_id);
    const first = await rpc('snapshot');
    assert.deepEqual(first.pending, [{ request_id: target.id, version: revoked.version, action: 'revoke' }]);
    assert.deepEqual(await rpc('snapshot'), first); // lost ack, still in flight
    const before = await snapshot(client);
    validate(before);
    return before;
  });
}

// Fixed 037 projection. Adding columns must not hide a change to any old field.
// One statement holds the same MVCC snapshot for all sections, including live access.
const sections = {
  schema_migrations: 'version,checksum,installed_at',
  studios: 'id,name,status,version',
  projects: 'id,studio_id,name,status,version',
  principals: 'id,studio_id,display_name,kind,owner_id,epoch,status,version',
  identities: 'id,studio_id,principal_id,issuer,subject,status,version',
  memberships: 'id,studio_id,principal_id,project_id,role,basis,starts_at,ends_at,status,version',
  installations: 'id,studio_id,product,adapter_version,credential_ref,status,version',
  product_owners: 'installation_id,principal_id',
  oidc_clients: 'client_id,kind,redirect_uri,logout_uri,enabled',
  links: 'id,studio_id,installation_id,principal_id,local_id,status,version',
  project_maps: 'id,studio_id,installation_id,project_id,local_id,status,version',
  profile_versions: 'project_id,profile_id,version,author_id,published_at,rule_count',
  profile_rules: 'project_id,profile_id,version,product,installation_id,object_type,object_id,operation,days',
  access_targets: 'installation_id,project_id,object_type,object_id,operation,local_role,generation',
  access_requests: 'id,batch_id,project_id,principal_id,profile_id,profile_version,installation_id,team_ids,' +
    'requested_by,lead_id,owner_id,status,version,expires_at,created_at,checked_at,preview',
  access_grants: 'id,request_id,request_version,membership_id,object_type,object_id,operation,local_role,' +
    'target_revision,starts_at,ends_at,revoked_at,link_id,map_id,link_version,map_version,installation_version,' +
    'psina.grant_live(id) AS live',
  access_decisions: 'decision_id,request_id,version,actor_id,outcome,occurred_at',
  adapter_registry: 'installation_id,fingerprint,revoked,contract_version,capability_version,registered_by,registered_at',
  adapter_streams: 'installation_id,client_id,sequence,generation,last_contact,last_ack,last_sync,pending_since,mode,pilot,inventory_id',
  adapter_events: 'installation_id,sequence,generation,event_id,reason,queued_at,deliveries,sent_at,ack_at,receipt,payload',
  adapter_inventories: 'inventory_id,installation_id,sequence,captured_at,report,approved_by,approved_at,target_mode,cohort',
  auth_events: 'id,actor_id,target_id,action,happened_at,reason',
  audit_log: 'audit_id,request_id,decision_id,studio_id,actor_id,executor_id,project_id,operation,outcome,reason,object_version,recorded_at',
  receipts: 'idempotency_key,receipt_id,studio_id,actor_id,project_id,operation,body_digest,audit_id,event_id,created_at',
  outbox: 'event_id,audit_id,queued_at,attempts,lease_id,lease_until,acknowledged_at',
};

export async function snapshot(client) {
  const projection = Object.entries(sections).map(([table, fields]) => {
    const where = table === 'schema_migrations' ? ' WHERE version<=37' : '';
    return `(SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text COLLATE "C"),'[]')
      FROM (SELECT ${fields} FROM psina.${table}${where}) t) AS ${table}`;
  });
  const { rows } = await client.query('SELECT ' + projection.join(',\n'));
  return rows[0];
}

function validate(data) {
  assert.equal(data.schema_migrations.length, 37);
  assert.equal(data.installations.length, 4);
  assert.equal(data.links.length, 9);
  assert.equal(data.project_maps.length, 8);
  assert.equal(data.access_grants.length, 9);
  assert.equal(data.access_requests.length, 9);
  assert.equal(data.adapter_streams.length, 4);
  assert.equal(data.adapter_inventories.length, 8);
  assert.equal(data.access_decisions.length, 46); // 9 × five versions and one revocation
  assert.equal(data.receipts.length, 2);
  for (const [project, lead] of Object.entries(projects)) {
    const audit = data.audit_log.find(x => x.project_id === project && x.actor_id === lead);
    assert.equal(audit.outcome, 'applied');
    const receipt = data.receipts.find(x => x.audit_id === audit.audit_id);
    assert.ok(data.outbox.some(x => x.event_id === receipt.event_id && x.audit_id === audit.audit_id));
  }
  for (const { product, installation_id, operation, object_type, object_id } of rules) {
    const stream = data.adapter_streams.find(x => x.installation_id === installation_id);
    assert.equal(stream.mode, 'managed');
    assert.equal(stream.sequence > stream.last_ack, product === 'lode');
    const inventory = data.adapter_inventories.find(x => x.inventory_id === stream.inventory_id);
    assert.equal(inventory.approved_by, 'owner');
    assert.deepEqual(inventory.report.authorship, [product + '/tide/asset:41', product + '/north/asset:42']);
    for (const [project, lead] of Object.entries(projects)) {
      const request = data.access_requests.find(x => x.installation_id === installation_id &&
        x.project_id === project && x.principal_id === 'dual');
      assert.equal(request.status, 'confirmed');
      assert.equal(request.lead_id, lead);
      assert.equal(request.owner_id, 'approver');
      const grant = data.access_grants.find(x => x.request_id === request.id);
      assert.equal(grant.live, true);
      assert.equal(grant.link_id, installation_id + '-dual');
      assert.deepEqual([grant.object_type, grant.object_id, grant.operation], [object_type, object_id, operation]);
    }
  }
  const withdrawal = data.access_requests.find(x => x.principal_id === 'ilya');
  assert.equal(withdrawal.status, 'revoking');
  assert.equal(data.access_grants.find(x => x.request_id === withdrawal.id).live, false);
  const stream = data.adapter_streams.find(x => x.installation_id === withdrawal.installation_id);
  const event = data.adapter_events.find(x => x.installation_id === stream.installation_id && x.sequence === stream.sequence);
  assert.equal(event.generation, stream.generation);
  assert.equal(event.deliveries, 2);
  assert.ok(event.sent_at && !event.ack_at && !event.receipt && stream.pending_since);
  assert.deepEqual(event.payload.pending, [{ request_id: withdrawal.id, action: 'revoke', version: withdrawal.version }]);
  assert.deepEqual(event.payload.assignments.map(x => x.project_id).sort(), ['north', 'tide']);
  return { request_id: withdrawal.id, event_id: event.event_id, generation: event.generation };
}

export function assertPreserved(before, after) {
  const pending = validate(before);
  for (const table of Object.keys(sections)) {
    assert.equal(sha(JSON.stringify(after[table])), sha(JSON.stringify(before[table])), 'Changed ' + table);
  }
  validate(after);
  return {
    beforeSha256: sha(JSON.stringify(before)), afterSha256: sha(JSON.stringify(after)),
    rows: Object.fromEntries(Object.keys(sections).map(key => [key, before[key].length])),
    projects: Object.keys(projects), live: 8, pending,
    streams: after.adapter_streams.map(({ installation_id, sequence, generation, last_ack }) =>
      ({ installation_id, sequence, generation, last_ack })),
  };
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const { withPostgres } = await import('../../scripts/lab-pg.mjs');
  await withPostgres(async db => {
    await install037(db.migrator);
    const before = await seedBaseline(db.migrator);
    const restarted = await db.restart();
    const after = await snapshot(restarted.migrator);
    const report = assertPreserved(before, after);
    for (const [table, column] of [['links', 'id'], ['profile_versions', 'author_id'],
      ['access_requests', 'status'], ['adapter_streams', 'generation'], ['adapter_events', 'receipt']]) {
      const changed = structuredClone(after);
      changed[table][0][column] = 'altered';
      assert.throws(() => assertPreserved(before, changed), /Changed /);
    }
    const { rows: [info] } = await restarted.migrator.query('SHOW server_version');
    console.log(JSON.stringify({ test: 'T171', schema: 37, restart: true, negativeProbes: 5,
      node: process.version, os: process.platform, postgres: info.server_version, ...report }));
  });
}
