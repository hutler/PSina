import { request } from 'node:https';
import { requireValid } from './store.mjs';

// A transport error has no HTTP status. TLS trust failures and malformed
// responses are explicit denials and must never enable cached reads.
export function createTransport({origin, installation, cert, key, ca}) {
  const target = new URL(origin);
  requireValid(target.protocol === 'https:' && target.origin === origin &&
    /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(installation) && cert && key && ca);
  const url = origin + '/adapter/' + installation;
  function refused(status) {
    return Object.assign(new Error('Adapter request refused'), {status});
  }
  return body => new Promise((resolve, reject) => {
    const req = request(url, {
      method:'POST', cert, key, ca, rejectUnauthorized:true, minVersion:'TLSv1.3', agent:false,
      signal:AbortSignal.timeout(3500), headers:{'Content-Type':'application/json', Accept:'application/json'}
    }, async response => {
      try {
        if (response.statusCode !== 200) return reject(refused(response.statusCode));
        requireValid(/^application\/json(?:;|$)/i.test(response.headers['content-type']));
        let size = 0;
        const parts = [];
        for await (const chunk of response) {
          size += chunk.length;
          requireValid(size <= 4 * 1024 * 1024);
          parts.push(chunk);
        }
        resolve(JSON.parse(Buffer.concat(parts).toString('utf8')));
      } catch {
        reject(refused(502));
      } finally { response.destroy(); }
    });
    req.once('error', error => {
      const unavailable = ['ECONNREFUSED','ECONNRESET','ENETUNREACH','EHOSTUNREACH',
        'ETIMEDOUT','ABORT_ERR','EAI_AGAIN','ENOTFOUND'].includes(error.code);
      reject(unavailable ? new Error('Adapter offline') : refused(403));
    });
    req.end(JSON.stringify({...body, schema_version:1}));
  });
}
