// Recovery rehearsal on synthetic accounts only. An isolated Synapse listener
// and a fresh copy of the operator journal are behind the closed HTTPS gate.
// The original operator journal is kept outside the restored state.
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {operator} from '../../messenger/operator.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {api,call} from '../messenger/server.mjs';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const who='/_matrix/client/v3/account/whoami';
const login='/_matrix/client/v3/login';

function verifyOrder(journal,order){
  const record=journal.prepare(`SELECT r.* FROM matrix_revoke r JOIN matrix_link l
    ON l.mxid=r.mxid AND l.job=r.id WHERE l.mxid=? AND r.confirmed IS NOT NULL`).get(order.mxid);
  const samples=hash(JSON.stringify(order.tokens.map(t=>[t.access_token,t.refresh_token??null])));
  if(!record || record.id!==order.id || record.reason!=='access_removed' ||
    record.reason!==order.reason || record.samples!==samples || record.checked!==order.tokens.length)
    throw Error('synapse_incomplete_history');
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
      assert.throws(()=>verifyOrder(db,order),/synapse_incomplete_history/);
      assert.throws(()=>verifyOrder(options.db,{...order,id:randomUUID()}),/synapse_incomplete_history/);
      assert.throws(()=>verifyOrder(options.db,{...order,tokens:order.tokens.slice(1)}),/synapse_incomplete_history/);
      await fenced();
      verifyOrder(options.db,order);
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
        accessTokensRejected:order.tokens.length,refreshTokensRejected:order.tokens.filter(t=>t.refresh_token).length,
        devicesAfter:0,historyPreserved:true,gateFenced:true,ageMs,reconcileMs,
        scope:'isolated_synapse_sqlite',independentCustodian:false};
    }finally{db.close();}
  };
}
