// The Synapse RP is registered by the real M17 ownership ceremony. The
// separate web RP can prove control of a PSina account, never chat access.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { createClient } from '../../examples/oidc/client.mjs';
import { startWeb } from '../../examples/oidc/web.mjs';
import { access } from '../../scripts/access-lab.mjs';
import { exchange, withAccounts } from '../../scripts/account-lab.mjs';
import { api } from '../../scripts/api-lab.mjs';
import { enroll } from '../../scripts/external-setup.mjs';
import { publisher } from '../extensions/signature.mjs';

const project='tide', installation='messenger-a', product='studio.messenger', host='127.0.0.2';
const key=()=>({idempotency_key:randomUUID()});

export async function prepare(lab){
  const save=data=>{
    const file=join(lab.db.root,randomUUID());
    writeFileSync(file,data,{flag:'wx',mode:0o600});
    return file;
  };
  const pem=name=>join(lab.db.root,'tls',name+'.pem');
  const probe_secret_file=save(randomBytes(32));
  const config=save(JSON.stringify({installation,studio:'tide',revision:1,origin:'https://'+host+':0',ip:host,
    tls_cert_file:pem('cert'),tls_key_file:pem('key'),probe_secret_file}));
  const script=fileURLToPath(new URL('../../messenger/probe.mjs',import.meta.url));
  const child=spawn(process.execPath,[script,config],{windowsHide:true,timeout:45000,stdio:['ignore','pipe','ignore']});
  const done=once(child,'close');
  try{
    const lines=createInterface({input:child.stdout});
    const {value}=await lines[Symbol.asyncIterator]().next();
    assert.ok(value,'Ownership listener did not start');
    const target=JSON.parse(value);
    assert.equal(target.installation,installation);
    assert.equal(target.product,product);
    assert.equal(target.adapter_fingerprint,null);
    assert.equal(target.redirect_uri,target.origin+'/_synapse/client/oidc/callback');
    assert.equal(target.logout_uri,target.origin+'/_synapse/client/oidc/backchannel_logout');
    assert.equal(target.origin,'https://'+host+':'+new URL(target.origin).port);
    const file=save(JSON.stringify({...target,ca_file:lab.caFile,probe_secret_file}));
    const pair=lab.command('extension-prepare',file);
    assert.equal((await done)[0],0,'Ownership listener did not complete');
    return {origin:target.origin,pair};
  }finally{
    if(child.exitCode===null && child.signalCode===null)child.kill();
    await done;
    unlinkSync(probe_secret_file);
  }
}

export async function linkingClient(lab){
  const host='127.0.0.3';
  const listener=createServer();
  listener.listen(0,host);
  await once(listener,'listening');
  const linkOrigin='https://'+host+':'+listener.address().port;
  await new Promise(resolve=>listener.close(resolve));
  const redirectUri=linkOrigin+'/callback';
  const linkPair=lab.command('oidc-client','web',redirectUri,linkOrigin+'/backchannel');
  const rp=await createClient({issuer:lab.base,ca:lab.ca,clientId:linkPair.client_id,
    clientSecret:linkPair.client_secret,redirectUri});
  async function login(person){
    const attempt=await rp.start();
    const response=await exchange(attempt.url,lab.ca,'GET',{Cookie:person.client.cookie});
    assert.ok([302,303].includes(response.status) && response.headers.location.startsWith(redirectUri+'?'),
      'PSina link authorization');
    const session=await rp.finish(attempt,response.headers.location);
    assert.ok(session.claims.sub===person.id && (await rp.userinfo(session.accessToken)).sub===person.id);
    return session;
  }
  return {linkOrigin,linkPair,rp,login};
}

async function setup(lab){
  const lead=await enroll(lab,null,'lead'), people={lead};
  for(const name of ['admin','anna','ilya','vera','other','device'])people[name]=await enroll(lab,lead,name);
  const {admin,anna,ilya,vera}=people;
  const change=async(call,...args)=>{
    const {rows:[row]}=await lab.db.app.query('SELECT psina.'+call+' AS ok',args);
    assert.equal(row.ok,true,call);
  };
  await change("create_project($1,'tide','Tide')",lead.id);
  await change("create_team($1,'tide','crew','Crew')",lead.id);
  const restoreMember=person=>change("add_team_member($1,'crew',$2,clock_timestamp()+interval '60 days')",
    lead.id,person.id);
  for(const person of [admin,anna,ilya,vera,people.device])await restoreMember(person);
  lab.command('extension-admin',admin.id,'enable');
  const operator=api(lab,admin);
  const author=publisher(lab);
  author.pin();
  const digest=author.stage(author.envelope(readFileSync(new URL('../../schemas/extensions/messenger.json',import.meta.url))));
  await operator('extensions/types',{digest,...key()});
  const {origin,pair}=await prepare(lab);
  await operator('extensions/installations',{installation,project,owner:admin.id,local_project:project,
    audience:'team',targets:[],...key()});
  const route='extensions/installations/'+installation+'/';
  async function transition(state,expected_version){
    const input={state,expected_version,audience:'team',permissions:[]};
    const {data}=await operator(route+'plan',input);
    const apply={...input,plan_digest:data.plan_digest,...key()};
    const pending=data.approval_required;
    const reply=await operator(route+'apply',apply,pending?202:200);
    const approved=pending?await api(lab,lead)(route+'apply',{...apply,...key()}):reply;
    assert.equal(approved.data.state,state);
    return approved.data;
  }
  await transition('verified',1);
  await transition('active',2);
  const link=await linkingClient(lab);
  assert.notEqual(link.linkPair.client_id,pair.client_id);
  async function exclude(person){
    assert.ok((await access(lead,'exclude',{project,subject:person.id})).ok);
  }
  async function block(person){
    const result=await lab.db.migrator.query(
      "UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1 AND status='active'",[person.id]);
    assert.equal(result.rowCount,1);
  }
  async function end(person,action){
    const result=await person.client.post(action);
    assert.equal(result.status,200,action);
  }
  async function rotate(){
    const previous=lab.key('init').kid;
    const kid=lab.key('stage').kid;
    assert.notEqual(kid,previous);
    const jwks=await exchange(lab.base+'/oidc/jwks',lab.ca,'GET');
    assert.equal(jwks.status,200);
    const keys=JSON.parse(jwks.raw).keys.map(k=>k.kid);
    assert.ok(keys.includes(previous) && keys.includes(kid));
    // Exercise the real publication grace period. Do not edit the database clock.
    await delay(5100);
    assert.equal(lab.key('activate',kid).kid,kid);
    const {idToken}=await link.login(lead);
    assert.equal(JSON.parse(Buffer.from(idToken.split('.')[0],'base64url')).kid,kid);
    return {previous,kid};
  }
  return {lab,people,installation,project,origin,pair,...link,exclude,restoreMember,block,rotate,
    logout:person=>end(person,'logout'),logoutAll:person=>end(person,'logout-all'),
    pause:()=>transition('paused',3)};
}

export async function withIdentity(test){
  return withAccounts(async lab=>{
    const ctx=await setup(lab);
    // The independent proof client has no persistent application session.
    // Use the reference RP to validate and acknowledge its signed logouts.
    const pem=name=>readFileSync(join(lab.db.root,'tls',name+'.pem'));
    const listener=await startWeb({issuer:lab.base,ca:lab.ca,cert:pem('cert'),key:pem('key'),
      clientId:ctx.linkPair.client_id,clientSecret:ctx.linkPair.client_secret,
      redirectUri:ctx.linkOrigin+'/callback'});
    try{return await test(ctx);}finally{await listener.close();}
  },{oidc:true,stablePorts:true});
}
