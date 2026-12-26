// Product-side reference endpoint. Only this process holds the adapter's
// mTLS identity. The caller never supplies a local result or an operation.
import {createServer} from 'node:https';
import {requireValid} from './store.mjs';

export function agentEndpoint({tls,post,machine}) {
  const server=createServer({...tls,minVersion:'TLSv1.3'},async (req,res)=>{
    res.setHeader('content-type','application/json');
    res.setHeader('cache-control','no-store');
    try {
      requireValid(req.method==='POST' && req.url==='/agent' && !req.headers.origin &&
        req.headers['content-type']==='application/json');
      let size=0;
      const parts=[];
      for await(const part of req) {
        size+=part.length;
        requireValid(size<=65536);
        parts.push(part);
      }
      const {proof,reservation}=JSON.parse(Buffer.concat(parts).toString('utf8'));
      // Route only agent queries. PSina authenticates every signed field.
      const call=JSON.parse(Buffer.from(proof.payload,'base64url').toString('utf8'));
      requireValid(['agent/list','agent/status','agent/execute','agent/result','agent/whoami'].includes(call.action));
      const validated=await post({action:'machine',proof});
      let reply=validated;
      if(call.action==='agent/execute') {
        const input=JSON.parse(Buffer.from(reservation.payload,'base64url').toString('utf8'));
        requireValid(input.executor_id===validated.executor_id && input.grant_id===validated.grant_id &&
          input.request_id===validated.request_id && input.public_key===call.public_key);
        reply=await machine.execute(reservation);
      } else if(call.action==='agent/result') {
        const saved=machine.receipt(validated.request_id);
        requireValid(saved && saved.grant_id===validated.grant_id && saved.executor_id===validated.executor_id);
        reply=await machine.retry(validated.request_id);
      }
      res.end(JSON.stringify(reply));
    } catch {
      res.writeHead(403);
      res.end('{"error":"denied"}');
    }
  });
  server.requestTimeout=10000;
  server.headersTimeout=5000;
  server.maxConnections=16;
  return server;
}
