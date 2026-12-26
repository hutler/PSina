import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import {
  linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const verifier = fileURLToPath(new URL('../../scripts/bundle/verify.mjs', import.meta.url));
const builder = fileURLToPath(new URL('../../scripts/bundle/build.mjs', import.meta.url));
const windows = process.platform === 'win32';
const platform = windows ? 'windows-x64' : 'linux-x64';
const exe = windows ? '.exe' : '';
const version = '0.0.1-test';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const publicDer = key => key.export({ type: 'spki', format: 'der' });

function fixture(t, { mockMigrations = true, server = Buffer.from('offline test') } = {}) {
  const tmp = mkdtempSync(join(tmpdir(), 'psina-bundle-'));
  t.after(() => rmSync(tmp, { recursive: true, force: true, maxRetries: 5 }));
  const root = join(tmp, 'bundle');
  const trust = join(tmp, 'external.der');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  writeFileSync(trust, publicDer(publicKey));
  const manifest = { format: 'psina-bundle-v1', version, platform, files: [] };
  function add(path, bytes) {
    const file = join(root, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, bytes);
    manifest.files.push({ path, size: bytes.length, sha256: sha256(bytes) });
  }
  for (const path of [
    'bin/psina-server' + exe, 'bin/psina' + exe, 'web/index.html',
    'postgres/bin/postgres' + exe, 'postgres/bin/initdb' + exe, 'postgres/bin/pg_ctl' + exe,
    'docs/INSTALL.md', 'sbom.json', 'licenses/PSina.txt', 'licenses/PostgreSQL.txt',
    'licenses/THIRD-PARTY.txt',
  ]) add(path, path === 'bin/psina-server' + exe ? server : Buffer.from('offline test'));
  if (mockMigrations) {
    add('migrations/001_core.sql', Buffer.from('SELECT 1;'));
    add('migrations/002_links.sql', Buffer.from('SELECT 2;'));
  }
  add('tools/verify.mjs', readFileSync(verifier));
  function seal(data = JSON.stringify(manifest)) {
    const bytes = Buffer.from(data);
    writeFileSync(join(root, 'manifest.json'), bytes);
    writeFileSync(join(root, 'manifest.sig'), sign(null, bytes, privateKey));
  }
  seal();
  function run(reason, key = trust, expected = version) {
    const result = spawnSync(process.execPath, [verifier, root, key, expected], {
      cwd: tmp, encoding: 'utf8', windowsHide: true, timeout: 10000,
    });
    assert.equal(result.status, reason ? 1 : 0, result.stderr);
    if (reason) {
      assert.equal(result.stdout, '');
      assert.deepEqual(JSON.parse(result.stderr), { verified: false, reason });
    } else {
      assert.equal(result.stderr, '');
      assert.deepEqual(JSON.parse(result.stdout), {
        verified: true, version, platform, count: manifest.files.length,
        manifestSha256: sha256(readFileSync(join(root, 'manifest.json'))),
      });
    }
  }
  return { tmp, root, trust, manifest, add, seal, run };
}

test('external trust, repeatable read-only CLI, no private key file', t => {
  const { tmp, root, manifest, run } = fixture(t);
  const snapshot = () => readdirSync(tmp, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile()).map(e => join(e.parentPath, e.name)).sort()
    .map(file => [file, sha256(readFileSync(file))]);
  const before = snapshot();
  assert.equal(before.length, manifest.files.length + 3);
  assert.deepEqual(readdirSync(tmp).sort(), ['bundle', 'external.der']);
  assert.equal(readFileSync(join(root, 'manifest.sig')).length, 64);
  run();
  run();
  assert.deepEqual(snapshot(), before);
});

test('reject replaced bytes of equal length, truncation and omission', t => {
  const { root, run } = fixture(t);
  const file = join(root, 'bin/psina' + exe);
  writeFileSync(file, 'changed test');
  run('hash_mismatch');
  writeFileSync(file, 'cut');
  run('invalid_size');
  rmSync(file);
  run('missing_file');
});

test('a signed executable containing a private-key header is rejected too', t => {
  // Synthetic bytes only. No private key is exported to the fixture.
  const server = Buffer.concat([Buffer.from(windows ? 'MZ' : '\x7fELF'), Buffer.alloc(65520),
    Buffer.from('-----BEGIN ' + 'ED25519 PRIVATE KEY-----'), Buffer.alloc(32)]);
  fixture(t, { server }).run('key_material');
});

test('lab packager refuses relative paths and existing contents before copying files', t => {
  const { tmp, root } = fixture(t);
  const before = readdirSync(root, { recursive: true }).sort();
  for (const [path, reason] of [['bundle', 'absolute_output_required'], [root, 'nonempty_or_unsafe_output']]) {
    const r = spawnSync(process.execPath, [builder, path], {
      cwd: tmp, encoding: 'utf8', windowsHide: true, timeout: 10000,
    });
    assert.equal(r.status, 1);
    assert.equal(r.stdout, '');
    assert.equal(JSON.parse(r.stderr).reason, reason);
  }
  assert.deepEqual(readdirSync(root, { recursive: true }).sort(), before);
});

test('verify signature before parsing and refuse a replacement root of trust', t => {
  const { root, trust, run, seal } = fixture(t);
  writeFileSync(join(root, 'manifest.json'), 'broken');
  run('invalid_signature');
  seal();
  const signature = join(root, 'manifest.sig');
  writeFileSync(signature, Buffer.alloc(64));
  run('invalid_signature');
  seal();
  const inside = join(root, 'key.der');
  writeFileSync(inside, readFileSync(trust));
  run('untrusted_key_location', inside);
  run('unexpected_file');
  rmSync(inside);
  writeFileSync(trust, publicDer(generateKeyPairSync('ed25519').publicKey));
  run('invalid_signature');
});

test('signed but wrong version, platform, format or incomplete bill of materials', t => {
  const { manifest, seal, run, trust } = fixture(t);
  run('wrong_version', trust, '0.0.2');
  seal(JSON.stringify({ ...manifest, platform: windows ? 'linux-x64' : 'windows-x64' }));
  run('wrong_platform');
  seal(JSON.stringify({ ...manifest, format: 'psina-bundle-v2' }));
  run('unsupported_manifest');
  manifest.files = manifest.files.filter(f => f.path !== 'licenses/PostgreSQL.txt');
  seal();
  run('incomplete_bundle');
});

test('reject ambiguous JSON, path aliases, case collisions and secret material', t => {
  const { manifest, seal, run, add } = fixture(t);
  seal(JSON.stringify(manifest).replace('{', '{"version":"0",'));
  run('invalid_encoding');
  const original = manifest.files[0];
  for (const [path, reason] of [
    ['../other', 'invalid_path'], ['C:/other', 'invalid_path'], ['nul.txt', 'invalid_path'],
    ['WEB/index.html', 'duplicate_entry'], ['signing.key', 'key_material'],
  ]) {
    manifest.files.push({ ...original, path });
    seal();
    run(reason);
    manifest.files.pop();
  }
  // Only a dummy header, split at a read boundary. The signer is never serialized.
  add('licenses/demo.txt', Buffer.from(' '.repeat(65530) + '-----BEGIN ' + 'PRIVATE KEY-----'));
  seal();
  run('key_material');
});

test('reject hard links and directory links without following them', t => {
  const { root, tmp, run } = fixture(t);
  const file = join(root, 'web/index.html');
  const link = join(tmp, 'alias');
  linkSync(file, link);
  run('not_regular_file');
  rmSync(link);
  const external = join(tmp, 'other');
  mkdirSync(external);
  symlinkSync(external, join(root, 'junction'), windows ? 'junction' : 'dir');
  run('unsafe_link');
});

test('require consecutive migrations and verify every signed SQL file', t => {
  const { root, manifest, add, seal, run } = fixture(t);
  add('migrations/004_policy.sql', Buffer.from('SELECT 4;'));
  seal();
  run('migration_gap');
  add('migrations/003_audit.sql', Buffer.from('SELECT 3;'));
  add('migrations/005_receipts.sql', Buffer.from('SELECT 5;'));
  seal();
  run();
  writeFileSync(join(root, 'migrations/005_receipts.sql'), 'SELECT 6;');
  run('hash_mismatch');
  manifest.files.push({ ...manifest.files.at(-1), path: 'migrations/003_other.sql' });
  seal();
  run('invalid_migration');
});

test('all SQL migrations of this revision fit the signed bundle layout', t => {
  const { add, seal, run } = fixture(t, { mockMigrations: false });
  const dir = fileURLToPath(new URL('../../migrations/', import.meta.url));
  for (const name of readdirSync(dir).filter(name => name.endsWith('.sql'))) {
    add('migrations/' + name, readFileSync(join(dir, name)));
  }
  seal();
  run();
});

test('only the exact pinned jose parser can contain its PEM marker', t => {
  const name = 'node_modules/jose/dist/webapi/key/import.js';
  const upstream = readFileSync(new URL('../../' + name, import.meta.url));
  for (const changed of [false, true]) {
    const { add, seal, run } = fixture(t);
    add(name, changed ? Buffer.concat([upstream, Buffer.from(' ')]) : upstream);
    seal();
    run(changed ? 'key_material' : undefined);
  }
});
