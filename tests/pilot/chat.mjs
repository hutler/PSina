// T227. Use the existing studio, directory, enabled type and issuer, not a
// second PSina fixture. Only synthetic chat accounts exist on this Synapse.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {startWeb} from '../../examples/oidc/web.mjs';
import {front} from '../../messenger/front.mjs';
import {operator} from '../../messenger/operator.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {api as actorApi} from '../../scripts/api-lab.mjs';
import {withBrowser} from '../messenger/browser.mjs';
import {linkingClient,prepare} from '../messenger/identity.mjs';
import {denied} from '../messenger/protocol.mjs';
import {api,call,withSynapse} from '../messenger/server.mjs';

const installation='messenger-a';
const mxid='@artist:chat.test';
const who='/_matrix/client/v3/account/whoami';
const account='/_synapse/admin/v2/users/'+encodeURIComponent(mxid);
const key=()=>({idempotency_key:randomUUID()});
const pem=(lab,file)=>readFileSync(join(lab.db.root,'tls',file+'.pem'));

async function install({lab,project,product,owner,admin=product,lead=owner}){
  const {origin,pair}=await prepare(lab);
  const request=actorApi(lab,admin);
  await request('extensions/installations',{installation,project,owner:product.id,
    local_project:project,audience:'team',targets:[],...key()});
  const route='extensions/installations/'+installation+'/';
  for(const [state,expected_version] of [['verified',1],['active',2]]){
    const desired={state,expected_version,audience:'team',permissions:[]};
    const {data}=await request(route+'plan',desired);
    const body={...desired,plan_digest:data.plan_digest};
    const result=await request(route+'apply',{...body,...key()},data.approval_required?202:200);
    const applied=data.approval_required?
      await actorApi(lab,lead)(route+'apply',{...body,...key()}):result;
    assert.equal(applied.data.state,state);
  }
  return {lab,project,installation,origin,pair};
}

async function exercise(ctx,browser,server,proof,artist,test){
  const {lab,origin}=ctx;
  const {base,admin,emergency}=server;
  const db=new DatabaseSync(join(lab.db.root,'pilot-chat.sqlite'));
  const devices=[];
  let gate,offline=false,current,previousCookie,recover;
  try{
    const open=()=>front({origin,element:browser.element,base,cert:pem(lab,'cert'),key:pem(lab,'key')});
    gate=await open();
    const options={db,installation,issuer:lab.base,clientId:proof.linkPair.client_id,admin,base};
    const op=operator(options);
    const flows=await exchange(origin+'/_matrix/client/v3/login',lab.ca,'GET');
    assert.equal(flows.status,200);
    assert.deepEqual(JSON.parse(flows.raw).flows.map(f=>f.type).sort(),['m.login.sso','m.login.token']);
    assert.equal((await exchange(origin+account,lab.ca,'GET')).status,404);
    const {claims}=await proof.login(artist);
    assert.ok(claims.sub===artist.id && (await op.provision({claims,mxid})).state==='active');

    async function login(person){
      const workspace=devices.length===0;
      assert.ok(person.id===artist.id && devices.length<2 && (workspace || offline) &&
        person.client.cookie && person.client.cookie!==previousCookie);
      const entry=await browser.signIn(person,mxid,{workspace});
      try{
        assert.ok(entry.userId===mxid && devices.every(d=>d.device!==entry.deviceId &&
          d.access_token!==entry.accessToken));
        const user=await api(base,who,entry.accessToken);
        assert.ok(user.user_id===mxid && user.device_id===entry.deviceId);
        devices.push({device:entry.deviceId,access_token:entry.accessToken,
          ...(entry.refreshToken?{refresh_token:entry.refreshToken}:{})});
        current=person;
        previousCookie=person.client.cookie;
      }finally{
        // Close the private Chrome profile, leaving the real Matrix device
        // tokens intact for subsequent checks. No credentials leave this scope.
        await entry.close();
      }
      if(server.snapshot && devices.length===2){
        const {checkpointChat}=await import('./chat-restore.mjs');
        recover=await checkpointChat({server,lab,origin,devices,mxid,options});
      }
      return {workspace,userVerified:true,sync:true};
    }

    async function closePortal(){
      assert.ok(devices.length===1 && !offline);
      const endpoint=await browser.closePortal();
      await assert.rejects(exchange(endpoint+'/',lab.ca,'GET'),e=>e.code==='ECONNREFUSED');
      offline=true;
      return {stopped:true};
    }

    async function deny(){
      assert.ok(offline && devices.length===2);
      const began=performance.now();
      const refusal=await denied(ctx,browser.element,current);
      assert.equal(refusal.reason,'access_denied');
      const order={id:randomUUID(),mxid,reason:'access_removed',
        tokens:devices.map(({access_token,refresh_token})=>({access_token,refresh_token}))};
      const result=await op.revoke(order);
      assert.ok(result.state==='confirmed' && result.checked===devices.length &&
        result.confirmedAt>=result.startedAt && op.status(mxid)?.id===order.id);
      assert.equal((await op.revoke(order)).confirmedAt,result.confirmedAt);
      for(const {access_token} of devices){
        const {status,data}=await call(base,who,access_token);
        assert.ok(status===401 && data.errcode==='M_UNKNOWN_TOKEN');
        const rejected=await exchange(origin+who,lab.ca,'GET',{Authorization:'Bearer '+access_token});
        assert.ok(rejected.status===401 && JSON.parse(rejected.raw).errcode==='M_UNKNOWN_TOKEN');
      }
      const rescue=await emergency();
      const state=await api(base,account,rescue.access_token);
      const inventory=await api(base,account+'/devices',rescue.access_token);
      assert.ok(state.locked && !state.erased && !state.deactivated &&
        inventory.total===0 && inventory.devices.length===0);
      const elapsedMs=Math.ceil(performance.now()-began);
      assert.ok(elapsedMs<=300000);
      const report={devices:devices.length,locked:true,emergency:true,confirmed:true,elapsedMs};
      if(process.env.PSINA_RESTORE_CHAT==='1'){
        assert.ok(recover);
        const restored=await recover(gate,order);
        await gate.close();
        gate=undefined;
        gate=await open();
        assert.equal((await exchange(origin+'/_matrix/client/v3/login',lab.ca,'GET')).status,200);
        for(const {access_token} of devices){
          const rejected=await exchange(origin+who,lab.ca,'GET',{Authorization:'Bearer '+access_token});
          assert.ok(rejected.status===401 && JSON.parse(rejected.raw).errcode==='M_UNKNOWN_TOKEN');
        }
        report.restore={...restored,edgeRechecked:true};
      }
      return report;
    }
    async function recheck(){
      assert.equal(devices.length,2);
      assert.equal((await exchange(origin+'/_matrix/client/v3/login',lab.ca,'GET')).status,200);
      for(const {access_token} of devices){
        const reply=await exchange(origin+who,lab.ca,'GET',{Authorization:'Bearer '+access_token});
        assert.ok(reply.status===401 && JSON.parse(reply.raw).errcode==='M_UNKNOWN_TOKEN');
      }
    }
    return await test({login,closePortal,deny,recheck});
  }finally{
    try{await gate?.close();}finally{db.close();}
  }
}

export async function withChat(ctx,test){
  const chat=await install(ctx);
  const {lab,artist}=ctx;
  const proof=await linkingClient(lab);
  assert.ok(proof.linkPair.client_id!==chat.pair.client_id);
  const listener=await startWeb({issuer:lab.base,ca:lab.ca,cert:pem(lab,'cert'),key:pem(lab,'key'),
    clientId:proof.linkPair.client_id,clientSecret:proof.linkPair.client_secret,
    redirectUri:proof.linkOrigin+'/callback'});
  try{
    return await withBrowser(chat,browser=>withSynapse(chat,browser.element,
      server=>exercise(chat,browser,server,proof,artist,test),
      {recovery:process.env.PSINA_RESTORE_CHAT==='1'}));
  }finally{await listener.close();}
}
