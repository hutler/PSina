// M00 uses the binary archives only. No npm lifecycle scripts or host services.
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

function run(name, args, input) {
  const exe = join(native, 'bin', name + (windows ? '.exe' : ''));
  // The server inherits pg_ctl's handles on Windows. Do not pipe its output to Node.
  const starting = name === 'pg_ctl' && args[0] === 'start';
  const r = spawnSync(exe, args, { cwd: root, env, input, encoding: 'utf8', windowsHide: true,
    timeout: 90000, stdio: starting ? 'ignore' : 'pipe' });
  if (r.error) throw r.error;
  if (r.status !== 0 || /(?:ERROR|FATAL|PANIC):/.test(r.stderr)) {
    const detail = starting && existsSync(join(root, 'postgres.log'))
      ? readFileSync(join(root, 'postgres.log'), 'utf8') : r.stderr;
    throw new Error(name + ' failed (' + (r.signal || r.status) + '): ' + (detail ?? '').trim());
  }
  return r.stdout;
}

function control(verb, ...args) {
  return run('pg_ctl', [verb, '-D', data, '-w', '-t', '60', ...args]);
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
  const secret = randomBytes(32).toString('hex');
  writeFileSync(password, secret + '\n', { mode: 0o600, flag: 'wx' });
  try {
    run('initdb', ['-D', data, '-U', 'psina_lab', '--pwfile=' + password, '--auth=scram-sha-256',
      '--no-locale', '--encoding=UTF8']);
  } finally {
    unlinkSync(password);
  }
  writeFileSync(join(data, 'postgresql.auto.conf'),
    "listen_addresses = '127.0.0.1'\nunix_socket_directories = ''\nport = " + port + '\n');
  for (const phase of ['write', 'read']) {
    // Let pg_ctl start the server under its restricted token on Windows.
    const client = new Client({ host: '127.0.0.1', port, user: 'psina_lab', database: 'postgres',
      password: secret, ssl: false, connectionTimeoutMillis: 10000, query_timeout: 10000 });
    try {
      control('start', '-l', join(root, 'postgres.log'));
      run('pg_ctl', ['status', '-D', data]);
      await client.connect();
      const { rows } = await client.query('SHOW data_directory');
      const canonical = path => path.replaceAll('\\', '/');
      if (canonical(rows[0].data_directory) !== canonical(data)) throw new Error('Unexpected server');
      if (phase === 'write') {
        await client.query('CREATE TABLE smoke (psina_probe integer PRIMARY KEY)');
        await client.query('INSERT INTO smoke VALUES ($1)', [42]);
      } else {
        const sql = await client.query('SELECT psina_probe FROM smoke');
        if (sql.rowCount !== 1 || sql.rows[0].psina_probe !== 42) throw new Error('SQL mismatch');
      }
    } finally {
      try { await client.end(); } finally {
        if (existsSync(join(data, 'postmaster.pid'))) control('stop', '-m', 'fast');
      }
    }
  }
} finally {
  if (existsSync(join(data, 'postmaster.pid'))) {
    throw new Error('PostgreSQL may still be running. Preserve and inspect ' + root);
  }
  rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
console.log(JSON.stringify({ postgres: '18.7', platform: pkg, restart: true, clientSql: 42, cleaned: true }));
