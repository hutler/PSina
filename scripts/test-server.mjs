import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { once } from 'node:events';
import { get } from 'node:https';
import { createHash } from 'node:crypto';
import { withPostgres } from './lab-pg.mjs';
import { testMigrations } from './test-migrations.mjs';
import { testAudit } from './test-audit.mjs';
import { testPolicy } from './test-policy.mjs';
import { testReceipts } from './test-receipts.mjs';

const exe = name => resolve('target/debug', name + (process.platform === 'win32' ? '.exe' : ''));
const service = exe('psina');
const sqlFiles = readdirSync('migrations').filter(x => /^\d{3}_.*\.sql$/.test(x)).sort();
const hashes = sqlFiles.map(name => createHash('sha256')
  .update(readFileSync(join('migrations',name),'utf8').replaceAll('\r\n','\n')).digest('hex'));

function run(file, args, expected = 0) {
  const cmd = spawnSync(file, args, { windowsHide: true, encoding: 'utf8', timeout: 15000 });
  if (cmd.error) throw cmd.error;
  assert.equal(cmd.status, expected, 'Unexpected exit: ' + cmd.stderr);
  return cmd;
}

function request(port, ca, path) {
  return new Promise((resolve, reject) => {
    const req = get({ hostname:'127.0.0.1', port, ca, path, agent:false }, response => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', chunk => body += chunk);
      response.on('end', () => resolve([response.statusCode, JSON.parse(body)]));
    });
    req.setTimeout(8000, () => req.destroy(new Error('probe timeout')));
    req.on('error', reject);
  });
}

async function probeServer(db, config, configPath) {
  const ca = readFileSync(config.ca_file);
  const child = spawn(service, ['serve', configPath, '--supervised'], { windowsHide: true });
  const done = once(child, 'close');
  let log = '';
  child.stderr.on('data', chunk => log += chunk);
  const watchdog = setTimeout(() => child.kill(), 35000);
  try {
    let first = '';
    for await (const chunk of child.stdout) {
      first += chunk.toString();
      if (first.includes('\n')) break;
    }
    assert.ok(first.includes('listening'), 'No HTTPS listener: ' + log);
    const port = Number(JSON.parse(first).listening.split(':').at(-1));
    const health = async expected => {
      assert.deepEqual(await request(port, ca, '/livez'), [200,{ live:true }]);
      assert.deepEqual(await request(port, ca, '/readyz'), [expected ? 200 : 503,{ ready:expected }]);
    };
    await health(true);
    await db.stop();
    await health(false);
    const restored = await db.restart();
    await health(true);
    await restored.migrator.query("UPDATE psina.schema_migrations SET checksum = 'changed' WHERE version=1");
    await health(false);
    await restored.migrator.query('UPDATE psina.schema_migrations SET checksum = $1 WHERE version=1',[hashes[0]]);
    await health(true);
    return restored;
  } finally {
    child.stdin.end();
    const [exit] = await done;
    clearTimeout(watchdog);
    assert.equal(exit,0);
    assert.equal(log,'');
  }
}

await withPostgres(async db => {
  const { root, port, appPassword, migratorPassword } = db;
  const tls = join(root,'tls');
  run(exe('examples/lab-cert'),[tls]);
  const save = (name,data) => {
    const path = join(root,name);
    writeFileSync(path,data,{mode:0o600});
    return path;
  };
  const database = { name:'postgres', port, password_file: save('runtime', appPassword) };
  const migration = save('migrate.json', JSON.stringify({
    ...database, password_file:save('migration',migratorPassword)
  }));
  const config = {
    database, listen:'127.0.0.1:0', server_name:'localhost',
    certificate_file:join(tls,'cert.pem'), private_key_file:join(tls,'key.pem'), ca_file:join(tls,'ca.pem')
  };
  const serve = save('server.json', JSON.stringify(config));
  for (const [invalid,code] of [
    [{server_name:'wrong.example.test'},'certificate_untrusted'],
    [{private_key_file:join(tls,'other.pem')},'certificate_key_mismatch'],
    [{password:appPassword},'config_invalid'],
    [{database:{...database,port:0}},'database_config_invalid'],
    [{database:{...database,password_file:'relative'}},'absolute_path_required']
  ]) {
    const path = save('invalid.json',JSON.stringify({...config,...invalid}));
    const cmd = run(service,['serve',path,'--supervised'],1);
    assert.equal(cmd.stdout,'');
    assert.equal(cmd.stderr.trim(),'psina: ' + code);
  }
  const migrate = applied => {
    const result = run(service,['migrate',migration]);
    assert.deepEqual(JSON.parse(result.stdout),{schema_version:sqlFiles.length,applied});
    assert.equal(result.stderr,'');
  };
  migrate(sqlFiles.length);
  migrate(0);
  await testMigrations(db);
  const history = 'SELECT version,checksum FROM psina.schema_migrations ORDER BY version';
  const ledger = async client => {
    const { rows } = await client.query(history);
    assert.deepEqual(rows,hashes.map((checksum,i) => ({version:i+1,checksum})));
    return rows.map(r => r.version);
  };
  const before = await ledger(db.app);
  let restored = await probeServer(db,config,serve);
  const after = await ledger(restored.app);
  await testAudit(restored);
  await testPolicy(restored);
  restored = await testReceipts(restored);
  console.log(JSON.stringify({ https:true, liveDuringOutage:true, readiness:[200,503,200,503,200], before, after }));

  // Simulate a previous release with a real row and only the first script applied.
  await restored.migrator.query('DROP SCHEMA psina CASCADE');
  await restored.admin.query('CREATE SCHEMA psina AUTHORIZATION psina_migrator; GRANT USAGE ON SCHEMA psina TO psina_app');
  await restored.migrator.query(readFileSync(join('migrations',sqlFiles[0]),'utf8'));
  await restored.migrator.query(`CREATE TABLE psina.schema_migrations (
    version integer PRIMARY KEY, checksum text NOT NULL,
    installed_at timestamptz NOT NULL DEFAULT clock_timestamp());
    INSERT INTO psina.studios(id,name) VALUES ('old','Before upgrade');
    INSERT INTO psina.schema_migrations(version,checksum) VALUES (1,'corrupt')`);
  assert.equal(run(service,['migrate',migration],1).stderr.trim(),'psina: schema_history_mismatch');
  await restored.migrator.query('UPDATE psina.schema_migrations SET checksum=$1',[hashes[0]]);
  // Fail the second DDL in 002 after memberships has been created.
  await restored.migrator.query('CREATE TABLE psina.identities (sentinel integer)');
  assert.match(run(service,['migrate',migration],1).stderr,/migration=2 sqlstate=42P07/);
  assert.deepEqual((await restored.migrator.query(`
    SELECT to_regclass('psina.memberships') AS partial, max(version) AS version
    FROM psina.schema_migrations`)).rows,[{partial:null,version:1}]);
  await restored.migrator.query('DROP TABLE psina.identities');
  migrate(sqlFiles.length - 1);
  migrate(0);
  await ledger(restored.app);
  assert.equal((await restored.migrator.query("SELECT name FROM psina.studios WHERE id='old'")).rows[0].name,'Before upgrade');
  console.log(JSON.stringify({ upgradeFrom:1, preserved:true, historyMismatch:'rejected',
    ddlRollback:true, secondPass:0, binarySha256:createHash('sha256').update(readFileSync(service)).digest('hex') }));
});
