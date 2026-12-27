// Local, disposable positive control. Never receives an endpoint or a credential.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {connect} from 'node:tls';
import {setTimeout as delay} from 'node:timers/promises';
import {withAccounts} from '../../../scripts/account-lab.mjs';
import {peer} from '../../../scripts/mtls.mjs';
import {selfTest,correlate} from './pressure.mjs';

// Date.now() may stay on the same tick throughout a local rejection. In
// this isolated positive control bracket each exchange with observed clock
// transitions. Never substitute these bounds for measured load latencies.
async function tick(){
  const before=Date.now(),limit=performance.now()+200;
  while(Date.now()===before){
    assert.ok(performance.now()<limit,'observer clock stalled');
    await delay(1);
  }
  assert.ok(Date.now()>before && Date.now()-before<=200,'observer clock jumped');
  return before;
}

await selfTest();
await withAccounts(async lab=>{
  const {hostname:host,port}=new URL(lab.adapterBase);
  assert.ok(['127.0.0.1','127.0.0.4'].includes(host));
  const pem=k=>readFileSync(join(lab.db.root,'tls','b-'+k+'.pem'));
  const options={host,port,cert:pem('cert'),key:pem('key'),ca:lab.ca,minVersion:'TLSv1.3'};
  const sockets=[],client=peer(lab,'b');
  const start=Date.now(),samples=[];
  try{
    await Promise.all(Array.from({length:32},()=>new Promise((resolve,reject)=>{
      const socket=connect(options,resolve);
      sockets.push(socket);
      socket.on('error',reject);
      socket.setTimeout(4000,()=>socket.destroy());
    })));
    const at=await tick();
    await assert.rejects(client.post('control',{}));
    await tick();
    samples.push({kind:'decision',index:0,atMs:at-start,latencyMs:Date.now()-at,status:0});
  }finally{for(const socket of sockets)socket.destroy();}
  await delay(350);
  const at=await tick();
  const response=await client.post('control',{});
  assert.equal(response.status,403);
  await tick();
  samples.push({kind:'decision',index:1,atMs:at-start,latencyMs:Date.now()-at,status:403});
  await delay(150);
  const result=correlate(lab.logs(),samples,start);
  assert.equal(result.counts.full,1);
  assert.equal(result.counts.dispatch,1);
  assert.equal(result.byStatus[0].matched,1);
  assert.equal(result.byStatus[403].matched,1);
  console.log('32 occupied, one refusal, slot reuse and distinct HTTP 403 confirmed');
},{oidc:true,adapters:true});
