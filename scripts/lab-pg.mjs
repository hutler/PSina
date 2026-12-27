import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from 'pg';

const windows = process.platform === 'win32';
if ((!windows && process.platform !== 'linux') || process.arch !== 'x64' || process.getuid?.() === 0) {
  throw new Error('Use an unprivileged x64 Windows or Linux account');
}
const pkg = windows ? 'windows-x64' : 'linux-x64';
const native = fileURLToPath(new URL('../node_modules/@embedded-postgres/' + pkg + '/native/', import.meta.url));
if (!existsSync(native)) throw new Error('Install platform binaries with npm ci --ignore-scripts');

export async function withPostgres(fn) {
  const port = await new Promise((resolve, reject) => {
    const socket = createServer().once('error', reject);
    socket.listen(0, '127.0.0.1', () => {
      const { port } = socket.address();
      socket.close(() => resolve(port));
    });
  });

  const root = mkdtempSync(join(tmpdir(), 'psina-pg-'));
  const data = join(root, 'data');
  const password = join(root, 'initial-password');
  const env = Object.fromEntries(Object.entries(process.env)
    .filter(([key]) => /^(path|home|userprofile|systemroot|windir|comspec|temp|tmp|tmpdir|pathext)$/i.test(key)));
  env.LC_ALL = 'C';

  function run(name, args) {
    const exe = join(native, 'bin', name + (windows ? '.exe' : ''));
    // The server inherits pg_ctl's handles on Windows. Do not pipe its output to Node.
    const starting = name === 'pg_ctl' && args[0] === 'start';
    const r = spawnSync(exe, args, { cwd: root, env, encoding: 'utf8', windowsHide: true,
      timeout: 90000, stdio: starting ? 'ignore' : 'pipe' });
    if (r.error) throw r.error;
    if (r.status !== 0 || /(?:ERROR|FATAL|PANIC):/.test(r.stderr)) {
      const detail = starting && existsSync(join(root, 'postgres.log'))
        ? readFileSync(join(root, 'postgres.log'), 'utf8') : r.stderr;
      const safe = (detail ?? '').trim().replace(/[0-9a-f]{64}/gi, '[redacted]');
      throw new Error(name + ' failed (' + (r.signal || r.status) + '): ' + safe);
    }
    return r.stdout;
  }

  function control(verb, ...args) {
    return run('pg_ctl', [verb, '-D', data, '-w', '-t', '60', ...args]);
  }

  const secret = randomBytes(32).toString('hex');
  const appPassword = randomBytes(32).toString('hex');
  const migratorPassword = randomBytes(32).toString('hex');
  const clients = new Set();

  async function connect(user, password, queryTimeout=10000) {
    const client = new Client({host:'127.0.0.1', port, user, password, database:'postgres',
      ssl:false, connectionTimeoutMillis:10000, query_timeout:queryTimeout});
    clients.add(client);
    client.once('end', () => clients.delete(client));
    await client.connect();
    return client;
  }
  async function stop() {
    try {
      await Promise.all([...clients].map(client => client.end()));
    } finally {
      if (existsSync(join(data, 'postmaster.pid'))) control('stop','-m','fast');
    }
  }
  async function start() {
    control('start','-l',join(root,'postgres.log'));
    run('pg_ctl',['status','-D',data]);
    const admin = await connect('psina_lab', secret);
    const { rows } = await admin.query('SHOW data_directory');
    const canonical = path => path.replaceAll('\\', '/');
    if (canonical(rows[0].data_directory) !== canonical(data)) throw new Error('Unexpected server');
    return admin;
  }
  async function restart() {
    await stop();
    return open(await start());
  }
  async function open(admin) {
    return { admin, app:await connect('psina_app', appPassword),
      migrator:await connect('psina_migrator', migratorPassword),
      connectAdmin:(timeout=10000)=>connect('psina_lab',secret,timeout),
      port, root, appPassword, migratorPassword, connect, stop, restart };
  }
  try {
    if (!windows) {
      // Restore only the pinned archive's SONAMEs in our private temp directory.
      const links = JSON.parse(readFileSync(join(native, 'pg-symlinks.json'), 'utf8'));
      for (const { source, target } of links) {
        symlinkSync(join(native, 'lib', basename(source)), join(root, basename(target)));
      }
      env.LD_LIBRARY_PATH = root + ':' + join(native, 'lib');
    }
    const version = run('postgres', ['--version']).trim();
    if (version !== 'postgres (PostgreSQL) 18.7') throw new Error('Unexpected engine: ' + version);

    writeFileSync(password, secret + '\n', { mode: 0o600, flag: 'wx' });
    try {
      run('initdb', ['-D', data, '-U', 'psina_lab', '--pwfile=' + password, '--auth=scram-sha-256',
        '--no-locale', '--encoding=UTF8']);
    } finally {
      unlinkSync(password);
    }
    writeFileSync(join(data, 'postgresql.auto.conf'),
      "listen_addresses = '127.0.0.1'\nunix_socket_directories = ''\nport = " + port + '\n');
    const admin = await start();
    // Only random hex strings generated above are interpolated as role passwords.
    await admin.query(`
      CREATE ROLE psina_migrator LOGIN PASSWORD '${migratorPassword}';
      CREATE ROLE psina_app LOGIN PASSWORD '${appPassword}';
      CREATE ROLE psina_auditor NOLOGIN;
      CREATE ROLE psina_dispatch NOLOGIN;
      REVOKE CREATE ON SCHEMA public FROM PUBLIC;
      CREATE SCHEMA psina AUTHORIZATION psina_migrator;
      GRANT USAGE ON SCHEMA psina TO psina_app;
    `);
    return await fn(await open(admin));
  } finally {
    await stop();
    rmSync(root, {recursive:true,force:true,maxRetries:5,retryDelay:200});
  }
}
