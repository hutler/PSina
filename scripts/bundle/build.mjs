// By default build a lab bundle. A candidate is signed separately in a clean job. The installer/verifier require neither Cargo nor npm.
// Use a private, quiescent workspace prepared by the locked build.
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import {
  constants, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url));
const platform = process.platform === 'win32' ? 'windows-x64' : 'linux-x64';
const exe = process.platform === 'win32' ? '.exe' : '';
const version = '1.0.0-rc.1';
const candidate = process.argv[3] === '--candidate';
const postgres = '18.7';
const packageName = '@embedded-postgres/' + platform;
const vendor = join(root, 'node_modules', packageName);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const read = file => readFileSync(file, 'utf8');
const json = file => JSON.parse(read(file));

function requireBuild(ok, reason) {
  if (!ok) throw new Error(reason);
}

function run(cmd, ...args) {
  return execFileSync(cmd, args, {
    cwd: root, encoding: 'utf8', windowsHide: true, maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function copy(source, dest) {
  const stat = lstatSync(source);
  requireBuild(stat.isFile() && stat.size, 'invalid_input_file');
  mkdirSync(dirname(dest), { recursive: true });
  copyFileSync(source, dest, constants.COPYFILE_EXCL);
}

function write(path, data) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, data, { flag: 'wx' });
}

function walk(dir, visit, prefix = '') {
  requireBuild(lstatSync(dir).isDirectory(), 'invalid_input_directory');
  const files = readdirSync(dir).sort();
  requireBuild(files.length, 'empty_input_directory');
  for (const name of files) {
    const path = join(dir, name);
    if (lstatSync(path).isDirectory()) walk(path, visit, prefix + name + '/');
    else visit(path, prefix + name);
  }
}

function inventory(dir) {
  const files = [];
  walk(dir, (source, path) => {
    requireBuild(lstatSync(source).isFile(), 'not_regular_file');
    const data = readFileSync(source);
    files.push({ path, size: data.length, sha256: sha256(data) });
  });
  return files;
}

// Include the host's default-feature normal and build graph (not the test graph).
// The inventory is intentionally broader than the linked machine code.
function rustInventory(delivery, notices) {
  const rustc = run('rustc', '-vV');
  const target = /^host: ([\w.-]+)\s*$/m.exec(rustc)?.[1];
  requireBuild(target, 'unknown_rust_host');
  const meta = JSON.parse(run('cargo', 'metadata', '--format-version', '1', '--frozen',
    '--filter-platform', target));
  const workspace = meta.packages.find(p => p.id === meta.resolve.root);
  requireBuild(workspace.name === 'psina' && workspace.version === version, 'wrong_workspace_version');
  const tree = run('cargo', 'tree', '--frozen', '--edges', 'normal,build', '--prefix', 'none',
    '--format', '{p}', '--target', target);
  const selected = new Set(tree.split(/\r?\n/).map(line => line.split(' ', 2).join(' ')));
  selected.delete('psina v' + version);
  const sums = new Map();
  for (const block of read(join(root, 'Cargo.lock')).split('[[package]]')) {
    const entry = /^name = "([^"]+)"\r?\nversion = "([^"]+)"\r?\nsource = "registry\+https:\/\/github.com\/rust-lang\/crates.io-index"\r?\nchecksum = "([0-9a-f]{64})"/m.exec(block);
    if (entry) sums.set(entry[1] + ' v' + entry[2], entry[3]);
  }
  const packages = [];
  for (const pkg of meta.packages) {
    const title = pkg.name + ' v' + pkg.version;
    if (!selected.delete(title)) continue;
    const hash = sums.get(title);
    requireBuild(hash && pkg.license, 'missing_registry_metadata');
    const dir = dirname(pkg.manifest_path);
    const files = readdirSync(dir).sort().filter(name =>
      /^(license|licence|notice|copyright|copying)([._-]|$)/i.test(name)
      && lstatSync(join(dir, name)).isFile());
    notices.push(title + ' — ' + pkg.license);
    for (const file of files) notices.push(file + '\n' + read(join(dir, file)));
    if (!files.length) notices.push('No root-level license or notice file found. Review required.');
    packages.push({ name: pkg.name, version: pkg.version, license: pkg.license,
      source: 'crates.io', sha256: hash, notices: files });
  }
  requireBuild(!selected.size && packages.length, 'incomplete_cargo_graph');
  const library = join(run('rustc', '--print', 'sysroot'), 'share', 'doc', 'rust', 'COPYRIGHT-library.html');
  if (existsSync(library)) copy(library, join(delivery, 'licenses', 'Rust-library.html'));
  return { target, compiler: rustc.split(/\r?\n/)[0], libraryNotices: existsSync(library),
    scope: 'cargo normal and build dependencies, including proc macros', packages };
}

function copyPostgres(delivery) {
  const pkg = json(join(vendor, 'package.json'));
  const pin = json(join(root, 'package-lock.json')).packages['node_modules/' + packageName];
  requireBuild(pkg.name === packageName && pkg.version === pin.version && pin.integrity &&
    pin.version.startsWith(postgres + '.'), 'wrong_postgres_package');
  const pg = join(delivery, 'postgres');
  const native = join(vendor, 'native');
  for (const dir of ['bin', 'lib', 'share']) {
    walk(join(native, dir), (path, name) => copy(path, join(pg, dir, name)));
  }
  const aliases = json(join(native, 'pg-symlinks.json'));
  for (const {source, target} of aliases) {
    // All aliases are confined to the pinned lib directory. Copy bytes to new
    // regular files so the verified tree contains neither symlinks nor hard links.
    for (const value of [source, target]) {
      requireBuild(/^native\/lib\/lib[a-z0-9_+-]+\.so(\.\d+)*$/i.test(value), 'invalid_soname');
    }
    copy(join(pg, 'lib', basename(source)), join(pg, 'lib', basename(target)));
  }
  requireBuild((platform === 'linux-x64') === (aliases.length > 0), 'wrong_sonames');
  return { name: 'PostgreSQL', version: postgres, license: 'PostgreSQL',
    archive: { name: packageName, version: pin.version, source: pin.resolved, integrity: pin.integrity,
      wrapperLicense: pin.license }, aliases };
}

function extras(delivery) {
  const put = name => copy(join(root,name),join(delivery,name));
  const tree = (name,allow) => walk(join(root,name),(path,relative)=>{
    if (allow(relative)) copy(path,join(delivery,name,relative));
  });
  const commit=run('git','rev-parse','HEAD');
  requireBuild(/^[a-f0-9]{40}$/.test(commit) && commit===process.env.GITHUB_SHA &&
    run('git','diff','--name-only','HEAD')==='','dirty_source');
  tree('docs',n=>n.endsWith('.md') && n!=='INSTALL.md');
  tree('examples',n=>n.endsWith('.mjs'));
  tree('adapters',n=>/\.(patch|mjs)$|\/LICENSE-/.test(n) && !n.endsWith('svn-test.patch'));
  tree('scripts/operations',n=>n.endsWith('.mjs') && n!=='rehearsal.mjs');
  tree('scripts/ax',n=>n.endsWith('.mjs'));
  for(const name of ['package-lock.json','Cargo.lock','LICENSE','README.md'])put(name);
  const items=json(join(root,'scripts','rc','products.json'));
  write(join(delivery,'products.json'),JSON.stringify({...items,commit,contract:1},null,2)+'\n');
  const npm=[];
  for(const [name,pkg] of Object.entries(json(join(root,'package-lock.json')).packages)){
    if(!name || pkg.dev || pkg.optional)continue;
    requireBuild(/^node_modules\/[a-z0-9-]+$/.test(name) && pkg.integrity &&
      json(join(root,name,'package.json')).version===pkg.version,'invalid_npm_component');
    tree(name,n=>!n.split('/').some(part=>part.startsWith('.') || ['test','tests','node_modules'].includes(part)) &&
      !n.endsWith('.map') && lstatSync(join(root,name,n)).size>0);
    npm.push({name:name.slice(13),version:pkg.version,license:pkg.license,integrity:pkg.integrity});
  }
  const node=join(delivery,'bin','node'+exe);
  copy(process.execPath,node);
  const license=[join(dirname(process.execPath),'LICENSE'),join(dirname(process.execPath),'..','LICENSE')]
    .find(existsSync);
  requireBuild(license,'node_license_required');
  copy(license,join(delivery,'licenses','Node.txt'));
  return {commit,run:process.env.GITHUB_RUN_ID,npm,
    node:{version:process.version,sha256:sha256(readFileSync(node))},products:items.products};
}

function populate(delivery, trusted) {
  for (const name of ['psina', 'psina-server']) {
    copy(join(root, 'target', candidate ? 'release' : 'debug', 'psina' + exe), join(delivery, 'bin', name + exe));
  }
  for (const name of ['account.html', 'account.css', 'account.js', 'portal.css', 'portal.js']) {
    copy(join(root, 'web', name), join(delivery, 'web', name === 'account.html' ? 'index.html' : name));
  }
  for (const name of readdirSync(join(root, 'migrations')).filter(n => n.endsWith('.sql'))) {
    copy(join(root, 'migrations', name), join(delivery, 'migrations', name));
  }
  copy(join(root, 'docs', 'INSTALL.md'), join(delivery, 'docs', 'INSTALL.md'));
  copy(join(root, 'LICENSE'), join(delivery, 'licenses', 'PSina.txt'));
  const tools = join(delivery, 'tools');
  copy(join(root, 'scripts', 'bundle', 'verify.mjs'), join(tools, 'verify.mjs'));
  walk(join(root, 'scripts', 'install'), (source, name) => copy(source, join(tools, 'install', name)));
  walk(tools, (source, name) => copy(source, join(trusted, name)));

  const database = copyPostgres(delivery);
  write(join(delivery, 'licenses', 'PostgreSQL.txt'), postgresCopyright);
  const notices = [
    candidate ? 'RELEASE CANDIDATE. Native dependency notices require review before distribution.' :
      'LAB ONLY — not cleared for distribution. Native dependency notices are incomplete.',
    'The wrapper license below is not a license for the embedded native libraries.',
    packageName + ' ' + database.archive.version, read(join(vendor, 'LICENSE.md')),
  ];
  const rust = rustInventory(delivery, notices);
  write(join(delivery, 'licenses', 'THIRD-PARTY.txt'), notices.join('\n\n') + '\n');
  const rc = candidate ? extras(delivery) : null;
  const files = inventory(delivery);
  const sbom = {
    format: candidate ? 'psina-rc-sbom-v1' : 'psina-lab-sbom-v1', ...rc, platform, version, publicationApproved: false,
    psina: { name: 'PSina', version, profile: candidate?'release':'debug', license: 'MIT', source: rc?.commit??'local workspace',
      cargoLockSha256: sha256(readFileSync(join(root, 'Cargo.lock'))),
      npmLockSha256: sha256(readFileSync(join(root, 'package-lock.json'))) },
    database, rust, nativeLibraries: files.filter(f => /^postgres\/.*\.(dll|so(\.\d+)*)$/i.test(f.path))
      .map(f => ({ path: f.path, sha256: f.sha256, version: null, license: null })),
    coverage: [
      'All payload file hashes except this SBOM and its signed envelope.',
      'PostgreSQL package provenance does not identify native dependencies individually.',
      'Native library licenses, precise versions, static and system dependencies require review.',
      candidate?'The operating system and product servers are external.':'Operator-provided Node.js 24+ and the operating system are not included.',
    ], files,
  };
  write(join(delivery, 'sbom.json'), JSON.stringify(sbom, null, 2) + '\n');
  return { packages: rust.packages.length, libraries: sbom.nativeLibraries.length };
}

function build() {
  requireBuild(process.argv.length === (candidate?4:3) && isAbsolute(process.argv[2]), 'absolute_output_required');
  requireBuild(process.arch === 'x64' && ['win32', 'linux'].includes(process.platform) &&
    Number(process.versions.node.split('.')[0]) >= 24, 'unsupported_platform');
  const output = resolve(process.argv[2]);
  if (!existsSync(output)) mkdirSync(output, { recursive: true, mode: 0o700 });
  requireBuild(lstatSync(output).isDirectory() && !readdirSync(output).length, 'nonempty_or_unsafe_output');
  for (const name of ['main.mjs', 'plan.mjs', 'linux.mjs', 'windows.mjs', 'windows.ps1']) {
    const source = join(root, 'scripts', 'install', name);
    requireBuild(existsSync(source) && lstatSync(source).isFile(), 'missing_installer');
  }
  const delivery = join(output, 'delivery');
  const trusted = join(output, 'trusted');
  const counts = populate(delivery, trusted);
  const bytes = Buffer.from(JSON.stringify({ format: 'psina-bundle-v1', platform, version,
    files: inventory(delivery) }));
  if(candidate){
    write(join(delivery,'manifest.json'),bytes);
    return {platform,version,...counts,manifestSha256:sha256(bytes),unsigned:true};
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ type: 'spki', format: 'der' });
  const trust = join(trusted, 'release.spki.der');
  write(trust, key);
  write(join(delivery, 'manifest.json'), bytes);
  write(join(delivery, 'manifest.sig'), sign(null, bytes, privateKey));
  const verified = JSON.parse(run(process.execPath, join(trusted, 'verify.mjs'), delivery, trust, version));
  requireBuild(verified.verified && verified.manifestSha256 === sha256(bytes), 'verification_failed');
  return { ...verified, ...counts, publicKeySha256: sha256(key), publicationApproved: false };
}

// Exact upstream license notice, https://github.com/postgres/postgres/blob/REL_18_7/COPYRIGHT
const postgresCopyright = "PostgreSQL Database Management System\n(also known as Postgres, formerly known as Postgres95)\n\nPortions Copyright (c) 1996-2026, PostgreSQL Global Development Group\n\nPortions Copyright (c) 1994, The Regents of the University of California\n\nPermission to use, copy, modify, and distribute this software and its\ndocumentation for any purpose, without fee, and without a written agreement\nis hereby granted, provided that the above copyright notice and this\nparagraph and the following two paragraphs appear in all copies.\n\nIN NO EVENT SHALL THE UNIVERSITY OF CALIFORNIA BE LIABLE TO ANY PARTY FOR\nDIRECT, INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES, INCLUDING\nLOST PROFITS, ARISING OUT OF THE USE OF THIS SOFTWARE AND ITS\nDOCUMENTATION, EVEN IF THE UNIVERSITY OF CALIFORNIA HAS BEEN ADVISED OF THE\nPOSSIBILITY OF SUCH DAMAGE.\n\nTHE UNIVERSITY OF CALIFORNIA SPECIFICALLY DISCLAIMS ANY WARRANTIES,\nINCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY\nAND FITNESS FOR A PARTICULAR PURPOSE.  THE SOFTWARE PROVIDED HEREUNDER IS\nON AN \"AS IS\" BASIS, AND THE UNIVERSITY OF CALIFORNIA HAS NO OBLIGATIONS TO\nPROVIDE MAINTENANCE, SUPPORT, UPDATES, ENHANCEMENTS, OR MODIFICATIONS.\n";

try {
  console.log(JSON.stringify(build()));
} catch (error) {
  console.error(JSON.stringify({ built: false,
    reason: /^[a-z_]+$/.test(error.message) ? error.message : 'build_failed',
    code: error.code ?? null }));
  process.exitCode = 1;
}
