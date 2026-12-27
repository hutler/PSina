// One-shot M17 ownership confirmation. No PSina credentials, database,
// product data or adapter private key are needed to run this listener.
import { createHash, createHmac, timingSafeEqual, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { lstatSync, readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { isIPv4 } from 'node:net';
import { isAbsolute } from 'node:path';

const id = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const fingerprint = cert => createHash('sha256').update(cert.raw).digest('hex');
function demand(ok) {
  if (!ok) throw Error('invalid_probe_configuration');
}
function read(path, secret=false) {
  demand(typeof path === 'string' && isAbsolute(path));
  const stat = lstatSync(path);
  demand(stat.isFile() && stat.size > 0 && stat.size <= 1024*1024);
  if (secret && process.platform !== 'win32') demand(!(stat.mode & 0o077));
  return readFileSync(path);
}
async function serve(configFile) {
  const config = JSON.parse(read(configFile).toString('utf8'));
  const keys = ['installation','studio','revision','origin','ip','tls_cert_file','tls_key_file',
    'adapter_cert_file','probe_secret_file'];
  demand(Object.keys(config).length === keys.length && keys.every(k => Object.hasOwn(config,k)));
  const { installation, studio, revision, ip } = config;
  const address = new URL(config.origin);
  const port = Number(address.port || 443);
  demand(id(installation) && id(studio) && Number.isSafeInteger(revision) && revision > 0);
  demand(address.protocol === 'https:' && address.origin === config.origin && isIPv4(ip));
  demand(ip !== '0.0.0.0' && (!isIPv4(address.hostname) || address.hostname === ip));
  demand((port !== 0 && address.hostname !== 'localhost') || ip.startsWith('127.'));
  const cert = read(config.tls_cert_file);
  const leaf = new X509Certificate(cert);
  demand(isIPv4(address.hostname) ? leaf.checkIP(ip) : leaf.checkHost(address.hostname));
  const tls_fingerprint = fingerprint(leaf);
  const adapter_fingerprint = fingerprint(new X509Certificate(read(config.adapter_cert_file)));
  demand(tls_fingerprint !== adapter_fingerprint);
  const key = read(config.tls_key_file,true);
  const secret = read(config.probe_secret_file,true);
  demand(secret.length === 32);
  let target, accepted = false;
  function mac(side,nonce) {
    const message = JSON.stringify(['psina-probe-v1',side,installation,studio,'studio.files',revision,
      target.origin,target.redirect_uri,target.logout_uri,adapter_fingerprint,nonce]);
    return createHmac('sha256',secret).update(message).digest();
  }
  const server = createServer({cert,key,minVersion:'TLSv1.3',maxHeaderSize:8192,
    requestTimeout:5000,headersTimeout:3000}, async (req,res) => {
    const reply = (status,body) => res.writeHead(status,{
      'Content-Type':'application/json','Cache-Control':'no-store','Connection':'close'
    }).end(body ? JSON.stringify(body) : '{}');
    try {
      if (accepted || !target || req.method !== 'POST' || req.url !== '/.well-known/psina/probe' ||
          req.headersDistinct.host?.length !== 1 || 'https://'+req.headers.host !== target.origin)
        return reply(404);
      if (req.headersDistinct['content-type']?.length !== 1 ||
          req.headers['content-type'].split(';')[0].trim().toLowerCase() !== 'application/json')
        return reply(415);
      let raw = '';
      req.setEncoding('utf8');
      for await (const chunk of req) {
        raw += chunk;
        if (raw.length > 1024) return reply(413);
      }
      const body = JSON.parse(raw);
      if (body?.installation !== installation || !digest(body.nonce) || !digest(body.mac) ||
          Object.keys(body).length !== 3 || raw.replace(/\s/g,'') !== JSON.stringify(body)) return reply(400);
      if (accepted || !timingSafeEqual(mac('request',body.nonce),Buffer.from(body.mac,'hex'))) return reply(403);
      accepted = true;
      // Let the final TLS response flush before releasing the listener.
      req.socket.once('close',() => server.close());
      reply(200,{nonce:body.nonce,mac:mac('response',body.nonce).toString('hex')});
    } catch {
      if (!res.headersSent) reply(400);
      else res.destroy();
    }
  });
  key.fill(0);
  server.maxConnections = 16;
  server.setTimeout(5000, socket => socket.destroy());
  const stop = () => { server.close(); server.closeAllConnections(); };
  const timer = setTimeout(stop,300000);
  process.once('SIGINT',stop);
  process.once('SIGTERM',stop);
  try {
    server.listen(port,ip);
    await once(server,'listening');
    if (!port) address.port = String(server.address().port);
    const origin = address.origin;
    target = {installation,studio,product:'studio.files',revision,origin,ip,tls_fingerprint,adapter_fingerprint,
      redirect_uri:origin+'/callback',logout_uri:origin+'/backchannel'};
    // The operator adds CA and shared-secret paths local to the PSina host.
    process.stdout.write(JSON.stringify(target)+'\n');
    await once(server,'close');
    demand(accepted);
  } finally {
    clearTimeout(timer);
    process.off('SIGINT',stop);
    process.off('SIGTERM',stop);
    if (server.listening) stop();
    secret.fill(0);
  }
}

try {
  demand(process.argv.length === 3);
  await serve(process.argv[2]);
} catch {
  process.stderr.write('files: probe_failed\n');
  process.exitCode = 1;
}
