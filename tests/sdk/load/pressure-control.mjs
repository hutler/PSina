// Local, disposable positive control. Never receives an endpoint or a credential.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {connect} from 'node:tls';
import {setTimeout as delay} from 'node:timers/promises';
import {withAccounts} from '../../../scripts/account-lab.mjs';
import {peer} from '../../../scripts/mtls.mjs';
import {selfTest,correlate} from './pressure.mjs';

await selfTest();
await withAccounts(async lab=>{
  const {hostname:host,port}=new URL(lab.adapterBase);
  assert.ok(['127.0.0.1','127.0.0.4'].includes(host));
  const pem=k=>readFileSync(join(lab.db.root,'tls','b-'+k+'.pem'));
  const options={host,port,cert:pem('cert'),key:pem('key'),ca:lab.ca,minVersion:'TLSv1.3'};
  const sockets=[],client=peer(lab,'b');
  // Only one probe at a time. Observe each transition before the next
  // action, without comparing Node and Rust wall clocks on Windows.
  // The actual load series still match independent traces at +/-5 ms.
  const start=Date.now();
  function counts(){
    const {full,dispatch}=correlate(lab.logs(),[],start).counts;
    return [full,dispatch];
  }
  async function observe(before,after){
    const end=performance.now()+1000;
    let seen=counts();
    while(seen.every((n,i)=>n===before[i]) && performance.now()<end){
      await delay(5);
      seen=counts();
    }
    assert.deepEqual(seen,after);
  }
  try{
    await Promise.all(Array.from({length:32},()=>new Promise((resolve,reject)=>{
      const socket=connect(options,resolve);
      sockets.push(socket);
      socket.on('error',reject);
      socket.setTimeout(4000,()=>socket.destroy());
    })));
    assert.deepEqual(counts(),[0,0]);
    await assert.rejects(client.post('control',{}));
    await observe([0,0],[1,0]);
  }finally{for(const socket of sockets)socket.destroy();}
  await delay(350);
  assert.deepEqual(counts(),[1,0]);
  const response=await client.post('control',{});
  assert.equal(response.status,403);
  await observe([1,0],[1,1]);
  await delay(150);
  assert.deepEqual(counts(),[1,1]);
  console.log('32 occupied, one refusal, slot reuse and distinct HTTP 403 confirmed');
},{oidc:true,adapters:true});
