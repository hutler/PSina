// Trusted, standalone preflight. Never import or execute code from the bundle.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createReadStream, lstatSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, sep } from 'node:path';

class Rejected extends Error {}

function check(condition, reason) {
  if (!condition) throw new Rejected(reason);
}

function regular(path, maxBytes) {
  const stat = lstatSync(path);
  check(stat.isFile() && stat.nlink === 1, 'not_regular_file');
  check(stat.size > 0 && stat.size <= maxBytes, 'invalid_size');
  return stat.size;
}

function readSmall(path, maxBytes) {
  regular(path, maxBytes);
  return readFileSync(path);
}

function trustedKey(root, path) {
  const rel = relative(root, realpathSync.native(path));
  check(rel.startsWith('..' + sep) || isAbsolute(rel), 'untrusted_key_location');
  const der = readSmall(path, 1024);
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' });
  check(key.asymmetricKeyType === 'ed25519' &&
    key.export({ type: 'spki', format: 'der' }).equals(der), 'invalid_key');
  return key;
}

function manifest(root, key, version, platform) {
  const bytes = readSmall(join(root, 'manifest.json'), 4 * 1024 * 1024);
  const signature = readSmall(join(root, 'manifest.sig'), 64);
  check(signature.length === 64 && verify(null, bytes, key, signature), 'invalid_signature');
  const m = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  // Require a single representation. Duplicate JSON keys cannot survive the round trip.
  check(bytes.equals(Buffer.from(JSON.stringify(m))), 'invalid_encoding');
  check(Object.keys(m).sort().join(',') === 'files,format,platform,version' &&
    m.format === 'psina-bundle-v1' && Array.isArray(m.files), 'unsupported_manifest');
  check(m.version === version && /^\d+\.\d+\.\d+(-[a-z0-9.-]+)?$/.test(version), 'wrong_version');
  check(m.platform === platform, 'wrong_platform');
  const files = new Map();
  const folded = new Set(['manifest.json', 'manifest.sig']);
  const migrations = new Set();
  for (const f of m.files) {
    check(Object.keys(f).sort().join(',') === 'path,sha256,size' && typeof f.path === 'string' &&
      Number.isSafeInteger(f.size) && f.size > 0 &&
      typeof f.sha256 === 'string' && /^[a-f0-9]{64}$/.test(f.sha256), 'invalid_entry');
    const parts = f.path.split('/');
    check(parts.length <= 16 && parts.every(p =>
      /^[a-z0-9_+-][a-z0-9_.+-]*$/i.test(p) && !p.endsWith('.') &&
      !/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(p)), 'invalid_path');
    check(!/\.(key|pem|pfx|p12|pk8)$/i.test(f.path), 'key_material');
    check(!folded.has(f.path.toLowerCase()), 'duplicate_entry');
    folded.add(f.path.toLowerCase());
    if (/^migrations\//i.test(f.path)) {
      const match = /^migrations\/(\d{3})_[a-z0-9_]+\.sql$/.exec(f.path);
      check(match && !migrations.has(Number(match[1])), 'invalid_migration');
      migrations.add(Number(match[1]));
    }
    files.set(f.path, f);
  }
  check(migrations.size > 0, 'incomplete_bundle');
  for (let i = 1; i <= migrations.size; i++) check(migrations.has(i), 'migration_gap');
  const exe = platform === 'windows-x64' ? '.exe' : '';
  for (const name of [
    'bin/psina-server' + exe, 'bin/psina' + exe, 'web/index.html',
    'postgres/bin/postgres' + exe, 'postgres/bin/initdb' + exe, 'postgres/bin/pg_ctl' + exe,
    'tools/verify.mjs', 'docs/INSTALL.md', 'sbom.json', 'licenses/PSina.txt',
    'licenses/PostgreSQL.txt', 'licenses/THIRD-PARTY.txt',
  ]) check(files.has(name), 'incomplete_bundle');
  return { files, manifestSha256: createHash('sha256').update(bytes).digest('hex') };
}

async function checkContent(path, entry) {
  check(regular(path, entry.size) === entry.size, 'invalid_size');
  const hash = createHash('sha256');
  let tail = '';
  // jose 6.3.1 checks pkcs8.indexOf against the PEM header literal. Require the exact upstream bytes.
  const parser = entry.path === 'node_modules/jose/dist/webapi/key/import.js' &&
    entry.sha256 === 'bc81b4854abd43d638b341c62218868da86db74f806e0975b4faeabc1870a4bd';
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk);
    const text = tail + chunk.toString('latin1');
    check(parser || !/-----BEGIN (?:[A-Z0-9 ]{1,40} )?PRIVATE KEY-----/.test(text), 'key_material');
    tail = text.slice(-80);
  }
  check(hash.digest('hex') === entry.sha256, 'hash_mismatch');
}

async function verifyTree(root, files, prefix = '') {
  // Traverse actual directory entries. Never resolve a path supplied by the manifest.
  const entries = readdirSync(root);
  check(entries.length > 0, 'empty_directory');
  for (const name of entries) {
    if (!prefix && (name === 'manifest.json' || name === 'manifest.sig')) continue;
    const id = prefix + name;
    const path = join(root, name);
    const stat = lstatSync(path);
    check(!stat.isSymbolicLink(), 'unsafe_link');
    if (stat.isDirectory()) {
      check(id.split('/').length < 16, 'invalid_path');
      await verifyTree(path, files, id + '/');
    } else {
      const entry = files.get(id);
      check(entry, 'unexpected_file');
      await checkContent(path, entry);
      files.delete(id);
    }
  }
}

try {
  const [directory, trust, version] = process.argv.slice(2);
  check(process.argv.length === 5, 'usage: verify.mjs DIRECTORY TRUSTED_SPKI_DER VERSION');
  check(process.arch === 'x64' && ['win32', 'linux'].includes(process.platform), 'unsupported_platform');
  const platform = process.platform === 'win32' ? 'windows-x64' : 'linux-x64';
  check(lstatSync(directory).isDirectory(), 'not_directory');
  const root = realpathSync.native(directory);
  const { files, manifestSha256 } = manifest(root, trustedKey(root, trust), version, platform);
  const count = files.size;
  await verifyTree(root, files);
  check(!files.size, 'missing_file');
  console.log(JSON.stringify({ verified: true, version, platform, count, manifestSha256 }));
} catch (error) {
  const reason = error instanceof Rejected ? error.message : 'unreadable_or_invalid_bundle';
  console.error(JSON.stringify({ verified: false, reason }));
  process.exitCode = 1;
}
