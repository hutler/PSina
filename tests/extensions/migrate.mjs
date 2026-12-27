// T173 / A17.1. Run from the repository root after cargo build --locked --bin psina.
// Each scenario owns an isolated database. Never accept a connection from the environment.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { withPostgres } from '../../scripts/lab-pg.mjs';
import { assertPreserved, install037, seedBaseline, snapshot } from './baseline.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const digest = value => sha(JSON.stringify(value));
const binary = resolve(process.env.CARGO_TARGET_DIR || 'target', 'debug',
  process.platform === 'win32' ? 'psina.exe' : 'psina');
const scripts = readdirSync('migrations').filter(x => x.endsWith('.sql')).sort().map((name, i) => {
  assert.match(name, /^\d{3}_[a-z0-9_]+\.sql$/);
  assert.equal(Number(name.slice(0, 3)), i + 1);
  const sql = readFileSync(join('migrations', name), 'utf8').replaceAll('\r\n', '\n');
  return { name, version: i + 1, sql, checksum: sha(sql) };
});
const latest = scripts.length;
assert.equal(scripts[37]?.name, '038_service_registry.sql');
assert.equal(scripts[38]?.name, '039_extension_trust.sql');
assert.equal(scripts[45]?.name, '046_shnir_detail.sql');
const legacySha256 = sha(scripts.slice(0, 37).map(({ name, sql }) => name + '\n' + sql).join(''));
assert.equal(legacySha256, '11d171a514f5dd9bc30781daa2de7c407becb38e70463860f27cf86b6976a995');

function migrator(db) {
  const save = (name, data) => {
    const file = join(db.root, name);
    writeFileSync(file, data, { mode: 0o600, flag: 'wx' });
    return file;
  };
  const path = save('db.json', JSON.stringify({
    name: 'postgres', port: db.port, password_file: save('pass', db.migratorPassword),
  }));
  return (applied, error) => {
    const result = spawnSync(binary, ['migrate', path], {
      encoding: 'utf8', windowsHide: true, timeout: 90000,
    });
    if (result.error || result.signal) throw new Error('Migration process failed');
    const diagnostics = result.stderr.trim().replaceAll('\r\n', '\n');
    if (error) {
      assert.equal(result.status, 1);
      assert.ok(!result.stdout && error.test(diagnostics), 'Unexpected migration failure');
      return;
    }
    assert.equal(result.status, 0);
    assert.ok(!diagnostics);
    const response = JSON.parse(result.stdout);
    assert.equal(response.schema_version, latest);
    assert.equal(response.applied, applied);
    return response.applied;
  };
}

async function ledger(client, expected = latest) {
  const { rows } = await client.query(`
    SELECT version,checksum,installed_at::text FROM psina.schema_migrations ORDER BY version`);
  assert.equal(rows.length, expected);
  for (const [i, row] of rows.entries()) {
    assert.equal(row.version, scripts[i].version);
    assert.equal(row.checksum, scripts[i].checksum);
  }
  return digest(rows); // includes timestamps, so a replay cannot silently rewrite the ledger
}

// Compare definitions without database-local OIDs or Windows checkout line endings.
async function schema(client) {
  const { rows } = await client.query(`
    SELECT 'relation' AS kind,c.relname::text AS name,c.relkind::text AS details,c.relacl::text AS acl
      FROM pg_class c WHERE c.relnamespace='psina'::regnamespace
    UNION ALL
    SELECT 'column',c.relname||'.'||a.attname,
      concat_ws('|',a.attnum,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,
        a.attcollation::regcollation::text,pg_get_expr(d.adbin,d.adrelid)),a.attacl::text
      FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
      LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
      WHERE c.relnamespace='psina'::regnamespace AND a.attnum>0 AND NOT a.attisdropped
    UNION ALL
    SELECT 'constraint',conrelid::regclass::text||'.'||conname,pg_get_constraintdef(oid),NULL
      FROM pg_constraint WHERE connamespace='psina'::regnamespace
    UNION ALL
    SELECT 'routine',oid::regprocedure::text,pg_get_functiondef(oid),proacl::text
      FROM pg_proc WHERE pronamespace='psina'::regnamespace
    UNION ALL
    SELECT 'trigger',tgrelid::regclass::text||'.'||tgname,pg_get_triggerdef(t.oid),NULL
      FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
      WHERE c.relnamespace='psina'::regnamespace AND NOT t.tgisinternal
    UNION ALL
    SELECT 'index',indexname,indexdef,NULL FROM pg_indexes WHERE schemaname='psina'
    UNION ALL
    SELECT 'view',viewname,definition,NULL FROM pg_views WHERE schemaname='psina'`);
  return digest(rows.map(row => JSON.stringify([row.kind, row.name,
    row.details?.replaceAll('\r\n', '\n'), row.acl])).sort());
}

const operations = [
  'lode/path/path.read', 'lode/path/path.write', 'lode/revision/revision.read', 'lode/revision/shelf.propose',
  'potaskuha/team/team.tasks', 'potaskuha/task/task.propose',
  'shnir/summary/summary.read', 'shnir/project/operator', 'shnir/project/raw.read', 'shnir/project/detail.read',
  'smelter/channel/channel.package', 'smelter/project/runs.read', 'smelter/project/logs.read',
  'smelter/project/build.start', 'smelter/project/build.cancel', 'smelter/project/build.retry',
  'smelter/project/build.publish',
].sort();

async function registry(client) {
  const { rows: [state] } = await client.query(`
    SELECT psina.registry_pristine() AS pristine,
      NOT EXISTS(SELECT FROM psina.extension_installations) AS empty,
      NOT psina.profile_operation('lode','path','article.read') AND
      NOT psina.revision_operation('lode',2,'path','path.read') AND
      NOT psina.revision_operation('shnir',1,'project','detail.read') AND
      NOT psina.revision_operation('shnir',3,'project','detail.read') AS closed`);
  assert.deepEqual(state, { pristine: true, empty: true, closed: true });
  const { rows: types } = await client.query(`
    SELECT t.product,t.publisher_id,r.revision,r.digest,r.manifest,r.manifest::text AS canonical
      FROM psina.service_types t FULL JOIN psina.service_revisions r USING(product,publisher_id)
      ORDER BY t.product COLLATE "C",r.revision`);
  assert.deepEqual(types.map(x => [x.product, Number(x.revision)]),
    [['lode', 1], ['potaskuha', 1], ['shnir', 1], ['shnir', 2], ['smelter', 1]]);
  assert.notEqual(types[2].digest, types[3].digest);
  for (const { product, publisher_id, revision, digest: hash, manifest, canonical } of types) {
    assert.equal(publisher_id, 'psina.builtin');
    assert.equal(sha(canonical), hash);
    const permissions = operations.filter(x => x.startsWith(product + '/'))
      .map(x => x.split('/')[2]).filter(op => Number(revision) === 2 || op !== 'detail.read').sort();
    assert.deepEqual(manifest, { service_type: product, schema_major: 1, revision: Number(revision),
      capabilities: { login: 'oidc', permissions } });
  }
  const { rows } = await client.query(`
    SELECT product,object_type,operation,psina.profile_operation(product,object_type,operation) AS allowed,
      psina.revision_operation(product,CASE WHEN product='shnir' THEN 2 ELSE 1 END,object_type,operation)
        AS published FROM psina.service_operations`);
  assert.ok(rows.every(x => x.allowed && x.published));
  assert.deepEqual(rows.map(x => [x.product, x.object_type, x.operation].join('/')).sort(), operations);
  return digest({ types, operations });
}

// Compare business facts across two independent runs with different UUIDs and clocks.
function facts(data) {
  const grantFacts = data.access_grants.map(g => {
    const r = data.access_requests.find(x => x.id === g.request_id);
    const m = data.project_maps.find(x => x.id === g.map_id);
    const l = data.links.find(x => x.id === g.link_id);
    return [r.project_id, r.principal_id, r.installation_id, r.requested_by, r.lead_id, r.owner_id,
      r.status, r.version, m.local_id, l.local_id, g.object_type, g.object_id, g.operation, g.local_role, g.live];
  });
  const sort = rows => rows.map(x => JSON.stringify(x)).sort();
  return digest({
    grants: sort(grantFacts), rules: sort(data.profile_rules),
    streams: sort(data.adapter_streams.map(s => [s.installation_id, s.mode, s.sequence, s.generation, s.last_ack])),
    inventories: sort(data.adapter_inventories.map(i => {
      // The report embeds the random primary key. Compare the relationship
      // across labs, retaining the exact UUID in the before/after snapshot.
      const {inventory_id, ...report} = i.report;
      assert.equal(inventory_id, i.inventory_id);
      return [i.installation_id, i.target_mode, i.approved_by, report];
    })),
    authors: sort(data.profile_versions.map(v => [v.project_id, v.profile_id, v.version, v.author_id])),
  });
}

async function clean(db) {
  const c = db.migrator;
  const applied = migrator(db)(latest);
  await ledger(c);
  const registrySha256 = await registry(c);
  const schemaSha256 = await schema(c);
  const factsSha256 = facts(await seedBaseline(c));
  return { applied, registrySha256, schemaSha256, factsSha256 };
}

// Simulate an imported historical rule in an isolated 037 database. The old
// physical FKs permit this product/installation mismatch, the 038 pair must not.
const conflictingRule = `
  INSERT INTO psina.profile_versions(project_id,profile_id,version,author_id,rule_count)
    VALUES ('tide','legacy-mismatch',1,'anna',1);
  INSERT INTO psina.profile_rules(project_id,profile_id,version,product,installation_id,
    object_type,object_id,operation,days)
    VALUES ('tide','legacy-mismatch',1,'lode','shnir-a','path','assets','path.read',2)`;

async function negatives(db) {
  const c = db.migrator;
  const migrate = migrator(db);
  await install037(c);
  const original = await seedBaseline(c);
  const oldSchema = await schema(c);
  const oldLedger = await ledger(c, 37);
  await c.query("UPDATE psina.schema_migrations SET checksum=repeat('0',64) WHERE version=37");
  const damaged = await snapshot(c);
  migrate(null, /^psina: schema_history_mismatch$/);
  assertPreserved(damaged, await snapshot(c));
  await c.query('UPDATE psina.schema_migrations SET checksum=$1 WHERE version=37', [scripts[36].checksum]);
  assertPreserved(original, await snapshot(c));

  // Also demonstrate rollback *after* migration 038 and its journal insert.
  await c.query('CREATE TABLE psina.extension_publishers (sentinel integer PRIMARY KEY)');
  const sentinelSchema = await schema(c);
  migrate(null, /^migration=39 sqlstate=42P07\npsina: migration_failed$/);
  assert.equal(await ledger(c, 37), oldLedger);
  assert.equal(await schema(c), sentinelSchema);
  assertPreserved(original, await snapshot(c));
  await c.query('DROP TABLE psina.extension_publishers');

  await c.query(conflictingRule);
  const conflict = await snapshot(c);
  migrate(null, /^migration=38 sqlstate=23503\npsina: migration_failed$/);
  assert.equal(await ledger(c, 37), oldLedger);
  assert.equal(await schema(c), oldSchema);
  assertPreserved(conflict, await snapshot(c));
  assert.equal((await c.query("SELECT to_regclass('psina.service_types') AS registry")).rows[0].registry, null);
  return { history: 'rejected', conflict038: '23503', conflict039: '42P07', partialMigration: false };
}

async function upgrade(db, fresh) {
  const c = db.migrator;
  const migrate = migrator(db);
  await install037(c);
  const before = await seedBaseline(c);
  assert.equal(Object.keys(before).length, 25);
  const oldSchema = await schema(c);
  const oldLedger = await ledger(c, 37);

  // Rehearse the return before cutover, without leaving any new DDL or data behind.
  await c.query('BEGIN');
  try {
    await c.query(`
      SET LOCAL search_path=pg_catalog,pg_temp;
      SELECT pg_advisory_xact_lock(1347635534,1);
      ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`);
    for (const { sql, version, checksum } of scripts.slice(37)) {
      await c.query(sql);
      await c.query('INSERT INTO psina.schema_migrations(version,checksum) VALUES($1,$2)', [version, checksum]);
    }
    await ledger(c);
    assert.equal(await registry(c), fresh.registrySha256);
    assertPreserved(before, await snapshot(c));
  } finally {
    await c.query('ROLLBACK');
  }
  assert.equal(await ledger(c, 37), oldLedger);
  assert.equal(await schema(c), oldSchema);
  const rollback = assertPreserved(before, await snapshot(c));

  const applied = migrate(latest - 37);
  const journal = await ledger(c);
  const after = await snapshot(c);
  const report = assertPreserved(before, after);
  const check = async () => {
    assert.equal(await ledger(c), journal);
    assert.equal(await schema(c), fresh.schemaSha256);
    assert.equal(await registry(c), fresh.registrySha256);
    const current = await snapshot(c);
    assertPreserved(before, current);
    assert.equal(facts(current), fresh.factsSha256);
  };
  await check();
  const reapplied = migrate(0);
  await check();
  // No resolver may accept that same legacy conflict once the FK exists.
  await assert.rejects(c.query(conflictingRule), { code: '23503' });
  await check();
  const { rows: [info] } = await c.query('SHOW server_version');
  return { applied, reapplied, rollback037Sha256: rollback.afterSha256,
    registryMatchesFresh: true, conflictRejected: true, postgres: info.server_version, ...report };
}

// Run the actual migrator from a committed, populated 045 ledger, and
// compare all original revision documents as well as the product state.
async function upgrade045(db, fresh) {
  const c = db.migrator;
  await install037(c);
  await c.query('BEGIN');
  try {
    await c.query(`
      SET LOCAL search_path=pg_catalog,pg_temp;
      SELECT pg_advisory_xact_lock(1347635534,1);
      ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`);
    for (const { sql, version, checksum } of scripts.slice(37, 45)) {
      await c.query(sql);
      await c.query('INSERT INTO psina.schema_migrations(version,checksum) VALUES($1,$2)', [version, checksum]);
    }
    await c.query('COMMIT');
  } catch (error) {
    await c.query('ROLLBACK');
    throw error;
  }
  await ledger(c, 45);
  const old = await seedBaseline(c);
  const first = async () => (await c.query(`
    SELECT product,digest,manifest::text AS canonical FROM psina.service_revisions
      WHERE revision=1 ORDER BY product COLLATE "C"`)).rows;
  const original = await first();
  assert.equal(original.length, 4);
  const migrate = migrator(db);
  const applied = migrate(latest - 45);
  await ledger(c);
  assert.deepEqual(await first(), original);
  assert.equal(await registry(c), fresh.registrySha256);
  assert.equal(await schema(c), fresh.schemaSha256);
  assertPreserved(old, await snapshot(c));
  assert.equal(migrate(0), 0);
  assert.deepEqual(await first(), original);
  const { rows } = await c.query(`
    SELECT digest FROM psina.service_revisions WHERE product='shnir' ORDER BY revision`);
  return { from: 45, applied, preserved: true, shnirDigests: rows.map(r => r.digest) };
}

let stage = 'binary';
try {
  const binarySha256 = sha(readFileSync(binary));
  stage = 'fresh';
  const fresh = await withPostgres(clean);
  stage = 'conflicts';
  const negative = await withPostgres(negatives);
  stage = 'upgrade';
  const migrated = await withPostgres(db => upgrade(db, fresh));
  stage = 'upgrade045';
  const from045 = await withPostgres(db => upgrade045(db, fresh));
  assert.equal(sha(readFileSync(binary)), binarySha256);
  const output = JSON.stringify({ test: 'T173', os: process.platform, node: process.version,
    revision: /^[0-9a-f]{40}$/.test(process.env.GITHUB_SHA) ? process.env.GITHUB_SHA : null,
    binarySha256, legacySha256, from: 37, to: latest,
    migrations: scripts.slice(37).map(({ name, checksum }) => ({ name, checksum })),
    fresh, negative, migrated, from045 });
  if (process.env.RUNNER_TEMP) {
    writeFileSync(join(process.env.RUNNER_TEMP, 'extension-migration.json'), output + '\n', { flag: 'wx' });
  }
  console.log(output);
} catch (error) {
  // Do not leak connection info, private paths, SQL parameters or raw database errors to Actions.
  const code = /^[A-Z0-9_]{1,32}$/.test(error.code) ? error.code : 'FAILED';
  const line = error.stack?.match(/migrate\.mjs:(\d+):/)?.[1] ?? null;
  console.error(JSON.stringify({ test: 'T173', stage, code, line }));
  process.exitCode = 1;
}
