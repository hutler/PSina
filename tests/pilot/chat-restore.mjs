// Recovery rehearsal on synthetic accounts only. An isolated Synapse listener
// and a fresh copy of the operator journal are behind the closed HTTPS gate.
// The original operator journal is kept outside the restored state.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {fileURLToPath} from 'node:url';
import {operator} from '../../messenger/operator.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {api,call} from '../messenger/server.mjs';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const who='/_matrix/client/v3/account/whoami';
const login='/_matrix/client/v3/login';

const witness=fileURLToPath(new URL('./chat-witness.mjs',import.meta.url));
async function verifyOrder(journal,binding,order,worker=witness){
  const samples=hash(JSON.stringify(order.tokens.map(t=>[t.access_token,t.refresh_token??null])));
  const digest=hash(JSON.stringify([binding,order.id,order.mxid,order.reason,samples,order.tokens.length]));
  const nonce=randomUUID();
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>/^(SystemRoot|windir)$/i.test(k)));
  const files=[worker,journal,journal+'-wal',journal+'-shm'];
  const unavailable=()=>Error('synapse_witness_unavailable');
  return new Promise((ok,fail)=>{
    const child=spawn(process.execPath,['--permission',...files.map(f=>'--allow-fs-read='+f),worker,journal],
      {env,stdio:['pipe','pipe','ignore'],timeout:15000,windowsHide:true});
    let reply='';
    child.once('error',()=>fail(unavailable()));
    child.stdin.on('error',()=>fail(unavailable()));
    child.stdout.setEncoding('utf8').on('data',data=>{
      reply+=data;
      if(reply.length>128)child.kill();
    });
    child.once('close',code=>{
      if(code===0 && reply==='confirmed '+nonce)return ok();
      if(code===2 && reply==='denied '+nonce)return fail(Error('synapse_incomplete_history'));
      fail(unavailable());
    });
    child.stdin.end(nonce+' '+digest);
  });
}

export async function checkpointChat({server,lab,origin,devices,mxid,options}){
  const {base,admin}=server;
  const room=await api(base,'/_matrix/client/v3/createRoom',admin,{preset:'private_chat',invite:[mxid]});
  const path='/_matrix/client/v3/rooms/'+encodeURIComponent(room.room_id);
  const user=devices[1].access_token;
  await api(base,path+'/join',user,{});
  const body=randomUUID();
  const event=await api(base,path+'/send/m.room.message/'+randomUUID(),user,{msgtype:'m.text',body},'PUT');
  const history=async token=>{
    const row=await api(base,path+'/event/'+encodeURIComponent(event.event_id),token);
    assert.ok(row.event_id===event.event_id && row.sender===mxid && row.content.body===body);
  };
  await history(admin);
  const at=performance.now();
  const file=join(lab.db.root,'operator-before.sqlite');
  const journal=join(lab.db.root,'pilot-chat.sqlite');
  const binding=hash(JSON.stringify([options.issuer,options.installation,'oidc-psina',options.clientId,'chat.test']));
  options.db.prepare('VACUUM INTO ?').run(file);
  const digest=hash(readFileSync(file));
  const restore=await server.snapshot();
  console.log('T227 chat checkpoint ready');

  return async(gate,order)=>{
    const started=performance.now();
    const account='/_synapse/admin/v2/users/'+encodeURIComponent(mxid);
    gate.pause();
    const fenced=async()=>{
      assert.equal((await exchange(origin+login,lab.ca,'GET')).status,503);
      for(const token of order.tokens){
        const reply=await exchange(origin+who,lab.ca,'GET',{Authorization:'Bearer '+token.access_token});
        assert.ok(reply.status===503 && !reply.raw);
      }
    };
    await fenced();
    await restore();
    await fenced();
    assert.ok(hash(readFileSync(file))===digest);
    const db=new DatabaseSync(file);
    try{
      // Private diagnostics must see the old state. A test that mistakenly
      // reconnects to the post-revocation server must fail here.
      const {access_token:rescue}=await server.emergency();
      assert.ok(!(await api(base,account,rescue)).locked);
      const stale=await api(base,account+'/devices',rescue);
      assert.ok(stale.total===devices.length &&
        devices.every(d=>stale.devices.some(row=>row.device_id===d.device)));
      const op=operator({...options,admin:rescue,db});
      assert.equal(op.status(mxid),null);
      async function refuse(request,reason=/synapse_incomplete_history/){
        await assert.rejects(request,reason);
        assert.equal(op.status(mxid),null);
        await fenced();
      }
      await refuse(verifyOrder(journal,binding,order,witness+'.missing'),/synapse_witness_unavailable/);
      await refuse(verifyOrder(journal+'.missing',binding,order),/synapse_witness_unavailable/);
      await refuse(verifyOrder(file,binding,order));
      await refuse(verifyOrder(journal,hash(binding),order));
      await refuse(verifyOrder(journal,binding,{...order,id:randomUUID()}));
      await refuse(verifyOrder(journal,binding,{...order,reason:'integration_off'}));
      await refuse(verifyOrder(journal,binding,{...order,tokens:order.tokens.slice(1)}));
      await refuse(verifyOrder(journal,binding,{...order,tokens:order.tokens.toReversed()}));
      await verifyOrder(journal,binding,order);
      const replay=await op.revoke(order);
      assert.ok(replay.id===order.id && replay.state==='confirmed' && replay.checked===devices.length);
      assert.equal((await op.revoke(order)).confirmedAt,replay.confirmedAt);
      assert.equal(db.prepare("SELECT count(*) AS n FROM matrix_log WHERE id=? AND step='confirmed'")
        .get(order.id).n,1);
      const locked=await api(base,account,rescue);
      const inventory=await api(base,account+'/devices',rescue);
      assert.ok(locked.locked && !locked.deactivated && !locked.erased &&
        inventory.total===0 && inventory.devices.length===0);
      for(const {access_token} of order.tokens){
        const response=await call(base,who,access_token);
        assert.ok(response.status===401 && response.data.errcode==='M_UNKNOWN_TOKEN');
      }
      await history(rescue);
      await fenced();
      const reconcileMs=Math.ceil(performance.now()-started);
      const ageMs=Math.ceil(started-at);
      assert.ok(reconcileMs<=3600000 && ageMs<=86400000);
      return {snapshotVerified:true,oldDevices:stale.total,orderReplayed:true,
        incompleteHistoryDenied:true,untrustedSamplesDenied:true,confirmedOnce:true,
        witness:{separateProcess:true,readOnly:true,credentialsSent:false,
          unavailableDenied:true,missingJournalDenied:true,wrongBindingDenied:true,
          wrongOrderDenied:true,wrongReasonDenied:true,fencedRefusals:8,
          independentHost:false,independentAccount:false},
        accessTokensRejected:order.tokens.length,refreshTokensRejected:order.tokens.filter(t=>t.refresh_token).length,
        devicesAfter:0,historyPreserved:true,gateFenced:true,ageMs,reconcileMs,
        scope:'isolated_synapse_sqlite',independentCustodian:false};
    }finally{db.close();}
  };
}
