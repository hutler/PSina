// Disposable M02 HTTPS lab. The CLI's one-time bootstrap output stays in memory.
import { spawn, spawnSync } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { join, resolve } from 'node:path';
import { withPostgres } from './lab-pg.mjs';

const exe = name => resolve(process.env.CARGO_TARGET_DIR || 'target', 'debug',
  name + (process.platform === 'win32' ? '.exe' : ''));
const service = exe('psina');

function run(file, args) {
  const cmd = spawnSync(file, args, { windowsHide:true, encoding:'utf8', timeout:30000 });
  if (cmd.error) throw cmd.error;
  // Do not echo stdout or stderr in failure diagnostics.
  if (cmd.status === 1 && !cmd.stdout && cmd.stderr.trim() === 'psina: bootstrap_denied') {
    throw new Error('bootstrap_denied');
  }
  if (cmd.status !== 0 || cmd.stderr) throw new Error('Account lab command failed: ' + cmd.status);
  return cmd.stdout;
}

function parse(raw) {
  try { return JSON.parse(raw); }
  catch { throw new Error('Expected JSON in account lab'); }
}

// Independent RFC 6238 / RFC 4226 client. The seed from /auth/setup is Base32.
export function totp(seed, offset = 0) {
  const bytes = [];
  let value = 0, bits = 0;
  if (typeof seed !== 'string' || !/^[A-Z2-7]+=*$/i.test(seed)) throw new Error('Invalid test seed');
  for (const char of seed.toUpperCase().replace(/=+$/, '')) {
    value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 255);
    }
  }
  if (!bytes.length || bits >= 5 || (value & ((1 << bits) - 1))) throw new Error('Invalid test seed');
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offset));
  const mac = createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
  const number = mac.readUInt32BE(mac[19] & 15) & 0x7fffffff;
  return String(number % 1000000).padStart(6,'0');
}

export function exchange(url, ca, method, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = request(url, { method, headers, ca, agent:false, rejectUnauthorized:true }, res => {
      let raw = '';
      res.setEncoding('utf8');
      res.on('data', chunk => raw += chunk);
      res.on('error', reject);
      res.on('end', () => resolve({status:res.statusCode, headers:res.headers, raw}));
    });
    req.on('error', reject);
    req.setTimeout(30000, () => req.destroy(new Error('Account lab HTTPS timeout')));
    req.end(body);
  });
}

export async function withAccounts(test, {oidc=false,external=false,adapters=false,stablePorts=false,beforeMigration}={}) {
  return withPostgres(async db => {
    const save = (name, data) => {
      const file = join(db.root, name);
      writeFileSync(file, data, { mode:0o600, flag:'wx' });
      return file;
    };
    const tls = join(db.root, 'tls');
    run(exe('examples/lab-cert'), [tls]);
    const caFile = join(tls, 'ca.pem');
    const ca = readFileSync(caFile);
    const database = { name:'postgres', port:db.port, password_file:save('runtime', db.appPassword) };
    const migration = save('migrate.json', JSON.stringify({
      ...database, password_file:save('migration', db.migratorPassword)
    }));
    const net=globalThis.sixNetwork;
    const host=net?.ip??(oidc?'127.0.0.4':'127.0.0.1');
    const keyDir=join(db.root,'signing');
    const settings = {
      database, listen:host+(net?':8443':':0'), server_name:net?'psina.studio.test':host, ca_file:caFile,
      ...(oidc && {oidc_key_dir:keyDir}),
      ...(external && {external_dir:db.root}),
      ...(adapters && {adapter_listen:host+(net?':8444':':0'),adapter_ca_file:join(tls,'adapter-ca.pem')}),
      factor_key_file:save('factor-key', randomBytes(32)),
      certificate_file:join(tls, 'cert.pem'), private_key_file:join(tls, 'key.pem')
    };
    const config = save('server.json', JSON.stringify(settings));
    if (beforeMigration) await beforeMigration(db);
    run(service, ['migrate', migration]);
    const command=(name,...args)=>parse(run(service,[name,migration,...args]));
    const key=(action,...args)=>command('oidc-key',keyDir,action,...args);
    if(oidc) key('init');
    const bootstrap = (studio, login) => {
      const result = parse(run(service, ['bootstrap', migration, studio, login]));
      if (typeof result.token !== 'string' || !result.token) throw new Error('No bootstrap token');
      return result.token;
    };

    let base, adapterBase, stop, log = '';
    async function shutdown() {
      if (stop) await stop();
    }
    async function restart() {
      await shutdown();
      const child = spawn(service, ['serve', config, '--supervised'], { windowsHide:true });
      const done = new Promise(resolve => child.once('close', resolve));
      child.stdin.on('error', () => {}); // The process may exit before stdin is closed.
      stop = async () => {
        stop = null;
        const kill = setTimeout(() => child.kill(), 10000);
        child.stdin.end();
        const code = await done;
        clearTimeout(kill);
        if (code !== 0) throw new Error('Account lab service exited with ' + code);
      };
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', data => log += data);
      const first = await new Promise((resolve, reject) => {
        let stdout = '';
        const timer = setTimeout(() => reject(new Error('Account lab startup timeout')), 20000);
        child.once('error', reject);
        child.stdout.setEncoding('utf8');
        child.stdout.on('data', chunk => log += chunk);
        const firstLine = chunk => {
          stdout += chunk;
          const end = stdout.indexOf('\n');
          if (end !== -1) {
            clearTimeout(timer);
            child.stdout.off('data', firstLine);
            resolve(stdout.slice(0, end));
          }
        };
        child.stdout.on('data', firstLine);
        done.then(() => {
          clearTimeout(timer);
          reject(new Error('No account lab listener'));
        });
      });
      const { listening, adapter_listening } = parse(first);
      if(net) {
        if(listening!==host+':8443'||adapter_listening!==host+':8444') throw Error('Wrong LAN listeners');
      } else {
      if (!listening.startsWith(host+':') || !/^127\.0\.0\.[14]:\d+$/.test(listening)) throw new Error('Unexpected account lab listener');
      if (adapters) {
        if (typeof adapter_listening !== 'string' || !adapter_listening.startsWith(host+':') ||
            !/^127\.0\.0\.[14]:\d+$/.test(adapter_listening) || adapter_listening === listening) {
          throw new Error('Unexpected adapter listener');
        }
      } else if (adapter_listening != null) {
        throw new Error('Unexpected active adapter listener');
      }
      }
      if (stablePorts) {
        // Let the OS choose addresses at first bind. Reuse those exact origins
        // for the registered OIDC issuer, IdP callbacks and adapter transports.
        if (!base) {
          settings.listen = listening;
          if (adapters) settings.adapter_listen = adapter_listening;
          writeFileSync(config, JSON.stringify(settings), {mode:0o600});
        } else if (listening !== settings.listen || (adapters && adapter_listening !== settings.adapter_listen)) {
          throw new Error('Account lab listener changed on restart');
        }
      }
      base = net?.issuer ?? 'https://' + listening;
      if (adapters) adapterBase = net?.adapter ?? 'https://' + adapter_listening;
      const ready = await exchange(base + '/readyz', ca, 'GET');
      if (ready.status !== 200 || !parse(ready.raw).ready) throw new Error('Account lab is not ready');
      return base;
    }

    function client(browserName = 'PSina-lab') {
      const c = {
        cookie:'', csrf:'', setCookie:[],
        async post(action, body = {}, extra = {}) {
          const headers = {
            'Content-Type':'application/json', 'User-Agent':browserName, Origin:base, 'X-PSina':'1',
            ...(c.cookie && { Cookie:c.cookie }), ...(c.csrf && { 'X-CSRF':c.csrf }), ...extra
          };
          for (const name in headers) if (headers[name] == null) delete headers[name];
          const response = await exchange(base + '/auth/' + action, ca, 'POST', headers, JSON.stringify(body));
          c.setCookie = response.headers['set-cookie'] ?? [];
          for (const line of c.setCookie) {
            if (!line.startsWith('__Host-psina=')) continue;
            const pair = line.split(';', 1)[0];
            c.cookie = pair === '__Host-psina=' ? '' : pair;
            c.csrf = '';
          }
          const data = parse(response.raw);
          if (response.status === 200 && data?.csrf) c.csrf = data.csrf;
          return {status:response.status, body:data};
        }
      };
      return c;
    }
    try {
      await restart();
      return await test({db, service, migration, get base() { return base; },
        get adapterBase() { return adapterBase; }, ca, caFile, client, bootstrap, shutdown, restart, command, key, logs:() => log});
    } finally {
      await shutdown();
    }
  });
}
