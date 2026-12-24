// M00 inventory of declared dependency licenses. Do not copy Cargo IDs, source
// URLs, manifest paths or diagnostics to the public report.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

function command(program, args) {
  return execFileSync(program, args, {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
}

function entry(name, { version, license }, direct) {
  if (!name || !version) throw new Error('incomplete package');
  return { name, version, direct, license: typeof license === 'string' ? license.trim() : '' };
}

function inventory() {
  const target = /^host: ([\w.-]+)\s*$/m.exec(command('rustc', ['-vV']))?.[1];
  if (!target) throw new Error('unknown rustc host');
  const metadata = JSON.parse(command('cargo', [
    'metadata', '--format-version', '1', '--frozen', '--filter-platform', target,
  ]));
  const workspace = new Set(metadata.workspace_members);
  const direct = new Set(metadata.resolve.nodes
    .filter(node => workspace.has(node.id)).flatMap(node => node.dependencies));
  const cargo = metadata.packages.filter(pkg => !workspace.has(pkg.id))
    .map(pkg => entry(pkg.name, pkg, direct.has(pkg.id)));

  const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'));
  if (lock.lockfileVersion !== 3 || !lock.packages?.['']) throw new Error('unknown npm lock');
  const manifest = lock.packages[''];
  const requested = new Set(Object.keys({
    ...manifest.dependencies, ...manifest.devDependencies, ...manifest.optionalDependencies,
  }));
  // Keep both platforms in scope, including packages not installed on this host.
  const npm = [];
  for (const [location, pkg] of Object.entries(lock.packages)) {
    if (location === '') continue;
    if (pkg.link || !location.startsWith('node_modules/')) throw new Error('unexpected npm layout');
    const alias = location.split('node_modules/').at(-1);
    const direct = location === 'node_modules/' + alias && requested.delete(alias);
    npm.push(entry(pkg.name ?? alias, pkg, direct));
  }
  if (requested.size > 0) throw new Error('missing npm dependency');
  return { target, cargo, npm };
}

try {
  const report = inventory();
  const missing = [...report.cargo, ...report.npm].filter(pkg => !pkg.license);
  if (missing.length) {
    for (const { name, version } of missing) console.error(`Missing license: ${name}@${version}`);
    process.exitCode = 1;
  } else {
    console.log(JSON.stringify(report, null, 2));
  }
} catch {
  console.error('Cannot read the inventory. Check rustc, cargo fetch --locked and the npm lockfile.');
  process.exitCode = 1;
}
