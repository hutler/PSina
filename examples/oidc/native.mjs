// Public native client, RFC 8252. No password collection or client secret.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { createClient } from './client.mjs';

async function systemBrowser(url) {
  const [file, args] = process.platform === 'win32'
    ? ['rundll32.exe', ['url.dll,FileProtocolHandler', url]]
    : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
  const processHandle = spawn(file, args, {shell:false, windowsHide:true, stdio:'ignore'});
  await once(processHandle, 'spawn');
  processHandle.unref();
}

export async function nativeLogin({issuer, clientId, ca, openBrowser = systemBrowser}, transport) {
  const receiver = createServer({maxHeaderSize:8192, requestTimeout:10000});
  receiver.listen(0, '127.0.0.1');
  await once(receiver, 'listening');
  try {
    const host = '127.0.0.1:' + receiver.address().port;
    const origin = 'http://' + host;
    const client = await createClient({issuer, clientId, ca, redirectUri:origin + '/callback'}, transport);
    const attempt = await client.start();
    let busy = false;
    return await new Promise((resolve, reject) => {
      const fail = () => reject(new Error('Native sign-in failed'));
      const timer = setTimeout(fail, 300000);
      receiver.once('close', () => clearTimeout(timer));
      receiver.on('error', fail);
      receiver.on('request', async (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        if (busy || req.method !== 'GET' || req.headers.host !== host ||
            !req.url.startsWith('/callback?') ||
            new URLSearchParams(req.url.slice('/callback?'.length)).get('state') !== attempt.state) {
          res.writeHead(400).end('Unexpected request.');
          return;
        }
        busy = true;
        try {
          const result = await client.finish(attempt, origin + req.url);
          const info = await client.userinfo(result.accessToken);
          if (info.sub !== result.claims.sub) throw new Error();
          res.end('Signed in. You may close this window.', () => resolve(result));
        } catch {
          res.writeHead(400).end('Sign-in not completed.', fail);
        }
      });
      Promise.resolve().then(() => openBrowser(attempt.url)).catch(fail);
    });
  } finally {
    receiver.close();
    receiver.closeAllConnections();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [, , issuer, clientId, caPath] = process.argv;
  try {
    if (!issuer || !clientId) throw new Error();
    await nativeLogin({issuer, clientId, ca:caPath ? readFileSync(caPath) : undefined});
    console.log(JSON.stringify({authenticated:true}));
  } catch {
    console.error('Sign-in failed. Usage: node examples/oidc/native.mjs ISSUER CLIENT_ID [CA_FILE]');
    process.exitCode = 1;
  }
}
