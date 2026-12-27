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
import {api,call,password,random} from './server.mjs';

const who='/_matrix/client/v3/account/whoami';
const login='/_matrix/client/v3/login';
const userPath=id=>'/_synapse/admin/v2/users/'+encodeURIComponent(id);
const mx=name=>'@'+name+':chat.test';
const alice=mx('author'), bob=mx('tester'), member=mx('member');
const token=t=>({access_token:t.accessToken});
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
  const localPassword=random(),message=random();
  try{
    console.log('T212 protocol');
    result.protocol=await protocol(ctx,element);
    assert.equal(result.protocol.flows.password,false);
    console.log('T214 identity');
    const {claims}=await ctx.login(anna);
    await api(base,userPath(alice),admin,{password:localPassword,displayname:'Pilot'},'PUT');
    const old=await password(base,alice,localPassword);
    const attempt=op.begin(claims);
    await assert.rejects(op.prove({id:attempt.id,token:old.access_token}));
    const auth=await password(base,alice,localPassword,attempt.challenge);
    const {mxid}=await op.prove({id:attempt.id,token:auth.access_token});
    assert.equal(mxid,alice);
    assert.throws(()=>op.consent({id:attempt.id,claims,mxid,accept:false}));
    const {receipt}=op.consent({id:attempt.id,claims,mxid,accept:true});
    const link={id:attempt.id,claims,receipt};
    assert.equal((await op.activate(link)).state,'active');
    await check(base,auth.access_token);
    await check(base,old.access_token);
    console.log('T213 Element SSO');
    const first=await signIn(anna,alice,{workspace:true});
    await first.close();
    result.identity.first=true;
    return result;
  }finally{await gate.close();db.close();}
}
