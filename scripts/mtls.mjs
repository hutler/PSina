// Only temporary credentials from the per-test lab. Each request uses a fresh TLS connection.
import {createHash, X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {request} from 'node:https';
import {join} from 'node:path';

export function peer(lab,name) {
  if (!['a','b','c','d','e','f'].includes(name)) throw new Error('Unknown fixture peer');
  const file = suffix => readFileSync(join(lab.db.root,'tls',name + '-' + suffix + '.pem'));
  const cert = file('cert'), key = file('key');
  const fingerprint = createHash('sha256').update(new X509Certificate(cert).raw).digest('hex');
  function post(id,body) {
    return new Promise((resolve,reject) => {
      const req = request(lab.adapterBase + '/adapter/' + encodeURIComponent(id), {
        method:'POST',agent:false,cert,key,ca:lab.ca,rejectUnauthorized:true,
        minVersion:'TLSv1.3',signal:AbortSignal.timeout(20000),
        headers:{'Content-Type':'application/json'}
      }, async response => {
        try {
          let raw = '';
          response.setEncoding('utf8');
          for await (const chunk of response) raw += chunk;
          resolve({status:response.statusCode,body:JSON.parse(raw)});
        } catch {
          reject(new Error('Invalid adapter response'));
        }
      });
      req.once('error',reject);
      req.end(JSON.stringify(body));
    });
  }
  return {fingerprint,post};
}
