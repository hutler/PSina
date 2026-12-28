// Real Element devices, Synapse Admin API and PSina revocation records.
// Never include response bodies, MXIDs, SID/device IDs or tokens in evidence.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {operator} from '../../messenger/operator.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {denied} from './protocol.mjs';
import {api,call} from './server.mjs';

const login = '/_matrix/client/v3/login';
const who = '/_matrix/client/v3/account/whoami';
const userPath = mxid => '/_synapse/admin/v2/users/'+encodeURIComponent(mxid);
const elapsed = start => Math.ceil(performance.now()-start);
const check = (ok,code) => { if (!ok) throw Error('synapse_access_'+code); };
const redirect = r => [302,303].includes(r.status) && r.headers.location;

async function start(ctx,element) {
  const request = ctx.origin+login+'/sso/redirect/oidc-psina?redirectUrl='+encodeURIComponent(element+'/');
  const response = await exchange(request,ctx.lab.ca,'GET');
  check(redirect(response),'sso');
  const url = new URL(response.headers.location);
  check(url.origin === ctx.lab.base && url.pathname === '/oidc/authorize'
    && url.searchParams.get('client_id') === ctx.pair.client_id,'client');
  const cookie = (response.headers['set-cookie'] ?? []).map(c=>c.split(';')[0])
    .filter(c=>/^oidc_session(?:_no_samesite)?=/.test(c)).join('; ');
  check(cookie,'cookie');
  return {url,cookie};
}

// A new membership by itself cannot restore the old Matrix identity.
async function rehire(ctx,element,op,mxid) {
  const {vera,other} = ctx.people;
  await ctx.restoreMember(vera);
  try {
    const {claims} = await ctx.login(vera);
    assert.throws(()=>op.begin(claims),/conflict/);
    await assert.rejects(op.provision({claims,mxid:'@replacement:chat.test'}),/conflict/);
    const replacement = await ctx.login(other);
    await assert.rejects(op.provision({claims:replacement.claims,mxid}),/conflict/);
    const attempt = await start(ctx,element);
    const issued = await exchange(attempt.url,ctx.lab.ca,'GET',{Cookie:vera.client.cookie});
    check(redirect(issued),'rehire_authorize');
    const callback = new URL(issued.headers.location);
    check(callback.origin === ctx.origin && callback.pathname === '/_synapse/client/oidc/callback'
      && callback.searchParams.has('code') && callback.searchParams.get('iss') === ctx.lab.base
      && callback.searchParams.get('state') === attempt.url.searchParams.get('state'),'rehire_callback');
    const rejected = await exchange(callback,ctx.lab.ca,'GET',{Cookie:attempt.cookie});
    check(rejected.status === 400 && !rejected.headers.location && rejected.raw.includes('mapping_error')
      && !rejected.raw.includes('loginToken='),'rehire_mapping');
  } finally { await ctx.exclude(vera); }
}

export async function access({ctx,browser,server,op,opts,gate,receipts,users}) {
  const {base,admin} = server;
  const {anna,ilya,vera} = ctx.people;
  const {alice,bob,member} = users;
  const deliveries = [];
  const account = mxid => api(base,userPath(mxid),admin);
  const devices = async mxid => {
    const response = await api(base,userPath(mxid)+'/devices',admin);
    check(response.total === response.devices.length,'inventory');
    return response.devices;
  };
  const grants = async person => (await ctx.lab.db.migrator.query(`
    SELECT g.sid,g.revoked_at IS NOT NULL AS revoked,q.sid IS NOT NULL AS queued,
      q.ack_at IS NOT NULL AS acked,q.attempts
    FROM psina.oidc_grants g LEFT JOIN psina.logout_queue q USING(sid)
    WHERE g.client_id=$1 AND g.principal_id=$2`,[ctx.pair.client_id,person.id])).rows;

  async function closed(mxid,locked) {
    const row = await account(mxid);
    check(Boolean(row.locked) === locked && !row.deactivated && !row.erased,'lock');
    check(!row.external_ids.some(e=>e.auth_provider === 'oidc-psina'),'external_id');
    assert.equal((await devices(mxid)).length,0);
  }
  async function oldToken(device) {
    const {status,data} = await call(base,who,device.accessToken);
    check(status === 401 && data.errcode === 'M_UNKNOWN_TOKEN','old_token');
  }

  async function scenario(person,mxid,reason,count,change) {
    const offline = reason === 'integration_off';
    const sessions = [];
    const previous = new Set((await grants(person)).map(row=>row.sid));
    try {
      for (let n=0;n<count;n++) sessions.push(await browser.signIn(person,mxid));
      const inventory = await devices(mxid);
      assert.equal(new Set(sessions.map(s=>s.deviceId)).size,count);
      for (const device of sessions) {
        const user = await api(base,who,device.accessToken);
        check(user.user_id === mxid && user.device_id === device.deviceId
          && inventory.some(d=>d.device_id === device.deviceId),'before');
      }
      const fresh = async () => (await grants(person)).filter(row=>!previous.has(row.sid));
      const before = await fresh();
      deliveries.push({person,ids:before.map(r=>r.sid)});
      assert.equal(before.length,count);
      check(before.every(row=>!row.revoked),'premature');
      const tokens = sessions.map(s=>({access_token:s.accessToken,
        ...(s.refreshToken ? {refresh_token:s.refreshToken} : {})}));
      const id = randomUUID();
      const order = {mxid,id,reason,tokens};
      const attempt = offline ? await start(ctx,browser.element) : null;
      const receiptOffset = receipts.length;
      const started = performance.now();
      if (offline) gate.pause();
      const transition = await change();
      const changedMs = elapsed(started);
      const after = await fresh();
      check(after.length === count && after.every(row=>row.revoked && row.queued),'issuer');
      let newLogin, pendingMs, retryMs;
      if (offline) {
        check(transition?.state === 'paused' && transition.waiting === true,'waiting');
        // Re-use the exact authorization request obtained from Synapse before
        // isolation. A dead reverse proxy alone would not prove issuer denial.
        const deniedCode = await exchange(attempt.url,ctx.lab.ca,'GET',{Cookie:person.client.cookie});
        check(deniedCode.status === 400 && !deniedCode.headers.location &&
          JSON.parse(deniedCode.raw).error === 'invalid_request','paused');
        newLogin = 'disabled_client';
        const external = await exchange(ctx.origin+who,ctx.lab.ca,'GET',
          {Authorization:'Bearer '+sessions[0].accessToken});
        check(external.status === 503 && !external.raw,'isolated');
        const disconnected = operator({...opts,base:'http://127.0.0.1:1'});
        const pending = await disconnected.revoke(order);
        pendingMs = elapsed(started);
        check(pending.state === 'pending' && pending.confirmedAt === null && pending.checked === 0,'pending');
        const again = operator(opts).status(mxid);
        check(again?.state === 'pending' && again.id === id && again.startedAt === pending.startedAt,'durable');
        await assert.rejects(op.unlink({mxid,id}),/denied/);
        await assert.rejects(op.unlock({mxid,id}),/denied/);
        await assert.rejects(op.revoke({...order,tokens:[]}),/conflict/);
        check(after.every(row=>!row.acked),'false_ack');
        // Wait for a real retry by the issuer, without adjusting its clock.
        for (;;) {
          const queue = await fresh();
          check(queue.length === count && queue.every(r=>!r.acked),'false_ack');
          if (queue.every(r=>r.attempts >= 2)) break;
          check(elapsed(started) < 30000,'delivery_retry');
          await delay(200);
        }
        retryMs = elapsed(started);
        // Observe the gap privately: the public gate is closed but Synapse
        // itself has not received a revocation yet.
        check((await call(base,who,sessions[0].accessToken)).status === 200,'pending_probe');
      } else {
        const refusal = await denied(ctx,browser.element,person);
        check(reason === 'blocked' ? refusal.reason === 'login_required' :
          refusal.reason === 'access_denied','new_login');
        newLogin = refusal.reason;
      }
      const result = await op.revoke(order);
      const confirmedMs = elapsed(started);
      check(result.state === 'confirmed' && result.checked === count && result.confirmedAt >= result.startedAt
        && result.reason === reason && result.id === id,'operator');
      const replay = await op.revoke(order);
      check(replay.confirmedAt === result.confirmedAt && replay.checked === count,'repeat');
      const deviceDenialMs = [];
      for (const device of sessions) {
        await oldToken(device);
        deviceDenialMs.push(elapsed(started));
      }
      assert.equal((await devices(mxid)).length,0);
      check((await account(mxid)).locked,'locked');
      const verifiedMs = elapsed(started);
      check(verifiedMs <= 300000,'deadline');
      await assert.rejects(op.unlock({mxid,id}),/denied/);
      const removed = await op.unlink({mxid,id});
      check(removed.unlinked && !removed.unlocked,'unlink');
      await closed(mxid,true);
      let recoveredMs;
      if (offline) {
        gate.resumeLogout();
        for(;;){
          const queue=await grants(person);
          if(queue.length && queue.every(r=>r.revoked && r.acked))break;
          check(elapsed(started)<60000,'pending_delivery');
          await delay(250);
        }
        recoveredMs=elapsed(started);
        check((await exchange(ctx.origin+login,ctx.lab.ca,'GET')).status===503,'closed_during_recovery');
        const released = await op.unlock({mxid,id});
        check(released.unlocked,'return');
        await closed(mxid,false);
      } else {
        await assert.rejects(op.unlock({mxid,id}),/denied/);
        await assert.rejects(op.revoke({...order,id:randomUUID(),reason:'integration_off'}),/conflict/);
        await closed(mxid,true);
      }
      for (const device of sessions) await oldToken(device);
      const acknowledgements = (await fresh()).filter(row=>row.acked).length;
      if (offline) assert.equal(acknowledgements,count);
      return {devices:count,newLogin,changedMs,pendingMs,retryMs,confirmedMs,deviceDenialMs,verifiedMs,recoveredMs,
        confirmed:true,remainingDevices:0,unlinked:true,unlocked:offline,replaySafe:true,
        queued:after.length,acknowledgements,refreshTokens:tokens.filter(t=>t.refresh_token).length,
        successfulCallbacksInWindow:receipts.slice(receiptOffset).filter(r=>r.status === 200).length};
    } finally { await Promise.all(sessions.map(s=>s.close())); }
  }

  const blocked = await scenario(ilya,bob,'blocked',2,()=>ctx.block(ilya));
  const excluded = await scenario(vera,member,'access_removed',1,()=>ctx.exclude(vera));
  await rehire(ctx,browser.element,op,member);
  await closed(member,true);
  const shutdown = await scenario(anna,alice,'integration_off',1,()=>ctx.pause());
  await closed(bob,true);
  await closed(member,true);
  await closed(alice,false);
  let delivered=0;
  for (const {person,ids} of deliveries) {
    const rows=(await grants(person)).filter(r=>ids.includes(r.sid));
    check(rows.length===ids.length && rows.every(r=>r.revoked && r.acked),'final_delivery');
    delivered+=rows.length;
  }
  return {blocked,excluded,rehireDenied:true,shutdown,delivered};
}
