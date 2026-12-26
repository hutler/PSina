import { request } from 'node:https';

// No automatic redirects. Only followProvider may advance to the next lab URL.
export function send(url, ca, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = request(url, {
      method:body ? 'POST' : 'GET', ca, headers, agent:false,
      rejectUnauthorized:true, signal:AbortSignal.timeout(10000)
    }, res => {
      let raw = '';
      res.setEncoding('utf8');
      res.on('data', chunk => raw += chunk);
      res.on('error', reject);
      res.on('end', () => resolve({
        headers:res.headers, status:res.statusCode,
        json() {
          try { return JSON.parse(raw); }
          catch { throw new Error('Expected provider JSON'); }
        }
      }));
    });
    req.on('error', reject);
    req.end(body?.toString());
  });
}
