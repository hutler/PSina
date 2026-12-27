import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {exchange} from '../../scripts/account-lab.mjs';
import {operator} from '../../messenger/operator.mjs';
import {front} from '../../messenger/front.mjs';
import {protocol,denied} from './protocol.mjs';
import {access} from './access.mjs';
import {api,call,password,random} from './server.mjs';

const who='/_matrix/client/v3/account/whoami';
const login='/_matrix/client/v3/login';
const userPath=id=>'/_synapse/admin/v2/users/'+encodeURIComponent(id);
const mx=name=>'@'+name+':chat.test';
const alice=mx('author'), bob=mx('tester'), member=mx('member');
const check=async(base,t,status=401)=>assert.equal((await call(base,who,t)).status,status);
const pem=(lab,name)=>readFileSync(join(lab.db.root,'tls',name+'.pem'));

export async function pilot(ctx,browser,server){
  const {lab,origin,installation,people:{anna,ilya,vera,other}}=ctx;
  const {element,signIn}=browser;
  const {base,admin,emergency}=server;
  const db=new DatabaseSync(join(lab.db.root,'pilot.db'));
  const opts={db,admin,base,installation,issuer:lab.base,clientId:ctx.linkPair.client_id};
  const op=operator(opts);
  const receipts=[];
  const gate=await front({origin,element,base,key:pem(lab,'key'),cert:pem(lab,'cert'),
    observeLogout:(status,body)=>receipts.push({status,body})});
  const result={browser:browser.browserVersion,identity:{},sessions:{}};
  const localPassword=random(),blockedPassword=random(),message=random();
  try{
    console.log('T212 protocol');
    result.protocol=await protocol(ctx,element);
    assert.equal(result.protocol.flows.password,false);
    console.log('T214 identity');
    const {claims}=await ctx.login(anna);
    const sharedAddress='shared@example.test';
    await api(base,userPath(alice),admin,{password:localPassword,displayname:'Pilot',
      threepids:[{medium:'email',address:sharedAddress}]},'PUT');
    const collision=await ctx.login(other);
    // Same address in an imported directory entry. No email from PSina is
    // needed or trusted. Even explicit provisioning must refuse an occupied ID.
    assert.ok(!Object.hasOwn(collision.claims,'email'));
    await assert.rejects(op.provision({mxid:alice,claims:collision.claims,email:sharedAddress}),/conflict/);
    assert.equal((await api(base,userPath(alice),admin)).external_ids.length,0);
    const closedRoom=await api(base,'/_matrix/client/v3/createRoom',admin,{preset:'private_chat'});
    const old=await api(base,login,null,{type:'m.login.password',identifier:{type:'m.id.user',user:alice},
      password:localPassword,refresh_token:true});
    assert.ok(old.refresh_token);
    const room=await api(base,'/_matrix/client/v3/createRoom',old.access_token,{preset:'private_chat'});
    const roomPath='/_matrix/client/v3/rooms/'+encodeURIComponent(room.room_id);
    const event=await api(base,roomPath+'/send/m.room.message/'+randomUUID(),old.access_token,
      {msgtype:'m.text',body:message},'PUT');
    const history=async accessToken=>{
      const e=await api(base,roomPath+'/event/'+encodeURIComponent(event.event_id),accessToken);
      assert.ok(e.sender===alice && e.content.body===message && e.event_id===event.event_id);
      const joined=await api(base,'/_matrix/client/v3/joined_rooms',accessToken);
      assert.ok(joined.joined_rooms.length===1 && joined.joined_rooms[0]===room.room_id &&
        !joined.joined_rooms.includes(closedRoom.room_id));
    };
    await history(old.access_token);
    const cancelled=op.begin(claims);
    assert.equal(op.cancel({...cancelled,claims}).state,'cancelled');
    await assert.rejects(op.prove({...cancelled,token:old.access_token}));
    assert.throws(()=>op.begin({...claims,iss:origin}));
    assert.throws(()=>op.begin({...claims,aud:ctx.pair.client_id}));
    const attempt=op.begin(claims);
    await assert.rejects(op.prove({id:attempt.id,token:old.access_token}));
    const auth=await password(base,alice,localPassword,attempt.challenge);
    const {mxid}=await op.prove({id:attempt.id,token:auth.access_token});
    assert.equal(mxid,alice);
    assert.throws(()=>op.consent({id:attempt.id,claims,mxid,accept:false}));
    const {receipt}=op.consent({id:attempt.id,claims,mxid,accept:true});
    const link={id:attempt.id,claims,receipt};
    assert.equal((await op.activate(link)).state,'active');
    assert.equal((await op.activate(link)).state,'active');
    await check(base,auth.access_token);
    await check(base,old.access_token);
    const refresh=await call(base,'/_matrix/client/v3/refresh',null,{refresh_token:old.refresh_token});
    assert.equal(refresh.status,401);
    assert.equal(refresh.data.errcode,'M_UNKNOWN_TOKEN');
    result.sessions.preLinkRefresh=refresh.status;
    const bypass=await exchange(origin+login,lab.ca,'POST',{'Content-Type':'application/json'},
      JSON.stringify({type:'m.login.password',identifier:{type:'m.id.user',user:alice},password:localPassword}));
    assert.equal(bypass.status,403);
    for(const [person,mxid] of [[ilya,bob],[vera,member],[ctx.people.device,mx('device')]]){
      const proof=await ctx.login(person);
      assert.equal((await op.provision({claims:proof.claims,mxid})).state,'active');
    }
    // Model a local fallback credential that would be usable after rollback.
    await api(base,userPath(bob),admin,{password:blockedPassword},'PUT');
    const fallback=await password(base,bob,blockedPassword);
    await api(base,'/_matrix/client/v3/logout',fallback.access_token,{});
    console.log('T213 Element SSO');
    const first=await signIn(anna,alice,{workspace:true});
    await history(first.accessToken);
    await first.close();
    await api(base,'/_matrix/client/v3/logout',first.accessToken,{});
    await check(base,first.accessToken);
    result.identity={first:true,created:3,noAutoLink:true,cancelled:true,noPasswordBypass:true,
      authorPreserved:true,noAdditionalRooms:true,linkReplay:true};
    console.log('T213 rotation');
    await ctx.rotate();
    const second=await signIn(anna,alice);
    await history(second.accessToken);
    await second.close();
    await api(base,'/_matrix/client/v3/logout',second.accessToken,{});
    result.rotation=true;
    console.log('T215 logout');
    const device=ctx.people.device;
    const [left,right]=await Promise.all([signIn(device,mx('device')),signIn(device,mx('device'))]);
    await left.close();await right.close();
    const time=()=>Math.round(performance.now());
    const then=time();
    await api(base,'/_matrix/client/v3/logout',left.accessToken,{});
    await check(base,left.accessToken);
    await check(base,right.accessToken,200);
    result.sessions.deviceMs=time()-then;
    const post=payload=>exchange(origin+'/_synapse/client/oidc/backchannel_logout',lab.ca,'POST',
      {'Content-Type':'application/x-www-form-urlencoded'},payload);
    const invalid=await post('logout_token=invalid');
    assert.ok([400,401,403].includes(invalid.status));
    await check(base,right.accessToken,200);
    const offset=receipts.length,begin=time();
    await ctx.logout(device);
    while(time()-begin<30000){
      if((await call(base,who,right.accessToken)).status===401)break;
      await delay(250);
    }
    await check(base,right.accessToken);
    result.sessions.issuerMs=time()-begin;
    const delivered=receipts.slice(offset).find(r=>r.status===200);
    assert.ok(delivered);
    const repeated=await post(delivered.body);
    assert.ok([200,400].includes(repeated.status));
    await check(base,right.accessToken);
    Object.assign(result.sessions,{invalid:invalid.status,replay:repeated.status,valid:delivered.status});
    console.log('T215 revocation');
    result.access=await access({ctx,browser,server,op,opts,gate,receipts,users:{alice,bob,member}});
    console.log('T216 local recovery');
    const management=await emergency();
    assert.equal((await api(base,userPath(bob),management.access_token)).locked,true);
    const localDenied=await call(base,login,null,{type:'m.login.password',
      identifier:{type:'m.id.user',user:bob},password:blockedPassword});
    assert.equal(localDenied.status,401);
    assert.equal(localDenied.data.errcode,'M_USER_LOCKED');
    const restored=await password(base,alice,localPassword);
    await history(restored.access_token);
    assert.ok(!lab.logs().includes(message));
    assert.ok(!JSON.stringify(result).includes(message));
    result.rollback={emergency:true,local:true,history:true,blocked:true,
      localDenial:localDenied.data.errcode,diagnosticMatches:0};
    return result;
  }finally{await gate.close();db.close();}
}
