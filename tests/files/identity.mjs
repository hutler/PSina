// Isolated PSina, real OIDC authorization and mTLS decisions. The port
// used for operator confirmation is released before starting the product.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createClient } from '../../examples/oidc/client.mjs';
import { createAuthority } from '../../files/authority.mjs';
import { access } from '../../scripts/access-lab.mjs';
import { exchange, withAccounts } from '../../scripts/account-lab.mjs';
import { api } from '../../scripts/api-lab.mjs';
import { enroll } from '../../scripts/external-setup.mjs';
import { peer } from '../../scripts/mtls.mjs';
import { publisher } from '../extensions/signature.mjs';

const project='tide', installation='files-a', product='studio.files', host='127.0.0.2';
const key=()=>({idempotency_key:randomUUID()});
const targets=[
  ['project','file.upload'], ['file','file.read'], ['file','share.create'], ['share','share.revoke']
].map(([object_type,operation])=>({object_type,object_id:project,operation,local_role:operation}));

async function prepare(lab,certificate){
  const save=data=>{
    const file=join(lab.db.root,randomUUID());
    writeFileSync(file,data,{flag:'wx',mode:0o600});
    return file;
  };
  const pem=name=>join(lab.db.root,'tls',name+'.pem');
  const probe_secret_file=save(randomBytes(32));
  const config=save(JSON.stringify({installation,studio:'tide',revision:1,origin:'https://'+host+':0',ip:host,
    tls_cert_file:pem('cert'),tls_key_file:pem('key'),adapter_cert_file:pem(certificate+'-cert'),probe_secret_file}));
  const script=fileURLToPath(new URL('../../files/probe.mjs',import.meta.url));
  const child=spawn(process.execPath,[script,config],{windowsHide:true,timeout:45000,stdio:['ignore','pipe','ignore']});
  const done=once(child,'close');
  try{
    const lines=createInterface({input:child.stdout});
    const {value}=await lines[Symbol.asyncIterator]().next();
    assert.ok(value,'Ownership listener did not start');
    const target=JSON.parse(value);
    assert.equal(target.installation,installation);
    assert.equal(target.product,product);
    assert.equal(target.adapter_fingerprint,peer(lab,certificate).fingerprint);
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

async function setup(lab){
  const lead=await enroll(lab,null,'lead'), people={lead};
  for(const name of ['admin','anna','ilya','vera','other','north']) people[name]=await enroll(lab,lead,name);
  const {admin,anna,ilya,vera,other,north}=people;
  const change=async(call,...args)=>{
    const {rows:[row]}=await lab.db.app.query('SELECT psina.'+call+' AS ok',args);
    assert.equal(row.ok,true,call);
  };
  await change("create_project($1,'tide','Tide')",lead.id);
  await change("create_project($1,'north','North')",lead.id);
  await change("change_project_owner($1,'north',$2,'transfer',1)",lead.id,north.id);
  await change("create_team($1,'tide','crew','Crew')",lead.id);
  const add=person=>change("add_team_member($1,'crew',$2,clock_timestamp()+interval '60 days')",
    lead.id,person.id);
  for(const person of [admin,anna,ilya,vera,other]) await add(person);
  lab.command('extension-admin',admin.id,'enable');
  const operator=api(lab,admin);
  const author=publisher(lab);
  author.pin();
  const digest=author.stage(author.envelope(readFileSync('schemas/extensions/files.json')));
  await operator('extensions/types',{digest,...key()});
  const service=await registerFiles(lab,lead,admin);
  const {authority,assign,link}=service;
  for(const person of [anna,ilya,vera,other])await link(person);
  for(const person of [anna,ilya,vera])await assign(person);
  async function exclude(person){
    assert.ok((await access(lead,'exclude',{project,subject:person.id})).ok);
    await authority.sync();
  }
  async function restoreMember(person){
    await add(person);
    if([anna,ilya,vera].includes(person))await assign(person);
  }
  return {...service,lab,people,exclude,restoreMember};
}

// The pilot publishes the same signed type into its own shared PSina lab.
export async function registerFiles(lab,lead,admin,certificate='a',productOwner=admin){
  const operator=api(lab,admin);
  const tls=file=>readFileSync(join(lab.db.root,'tls',file+'.pem'));
  const authorityConfig={origin:lab.adapterBase,installation,project,
    cert:tls(certificate+'-cert'),key:tls(certificate+'-key'),ca:lab.ca};
  const authority=createAuthority(authorityConfig);
  const {origin,pair}=await prepare(lab,certificate);
  const options={host,origin,cert:tls('cert'),key:tls('key'),ca:lab.ca,issuer:lab.base,
    clientId:pair.client_id,clientSecret:pair.client_secret,installation,project,authority};
  const permissions=targets.map(t=>t.operation);
  await operator('extensions/installations',{installation,project,owner:productOwner.id,local_project:project,
    audience:'team',targets,...key()});
  await authority.probe();
  async function transition(state,expected_version){
    const input={state,expected_version,audience:'team',permissions};
    const route='extensions/installations/'+installation+'/';
    const {data}=await operator(route+'plan',input);
    const apply={...input,plan_digest:data.plan_digest,...key()};
    const pending=data.approval_required;
    const reply=await operator(route+'apply',apply,pending?202:200);
    const approved=pending?await api(lab,lead)(route+'apply',{...apply,...key()}):reply;
    assert.equal(approved.data.state,state);
  }
  await transition('verified',1);
  await transition('active',2);
  const rp=await createClient({...options,redirectUri:origin+'/callback'});
  async function login(person,expected=303,client=rp){
    const start=await client.start();
    const response=await exchange(start.url,lab.ca,'GET',{Cookie:person.client.cookie});
    if(expected===403){
      assert.equal(response.status,403);
      assert.ok(!response.headers.location);
      return;
    }
    assert.ok([302,303].includes(response.status),'OIDC authorization');
    const session=await client.finish(start,response.headers.location);
    assert.ok(session.claims.sub===person.id && (await client.userinfo(session.accessToken)).sub===person.id);
    return session;
  }
  async function link(person){
    const invoke=async(action,body={})=>{
      const {status,body:result}=await person.client.post('adapter',{action,installation,...body});
      assert.equal(status,200,action);
      return result;
    };
    const {accessToken}=await login(person);
    const {id,challenge}=await invoke('begin-link');
    const proof={actor:person.id,accessToken,id};
    await authority.prove({...proof,challenge});
    await invoke('consent',{id,local_id:person.id,accept:true});
    await authority.activate({...proof,receiptId:randomUUID()});
  }
  const profile='files';
  const rules=targets.map(({object_type,object_id,operation})=>({
    product,installation_id:installation,object_type,object_id,operation,days:45
  }));
  const {version}=await access(lead,'publish',{project,profile,expected:0,rules});
  async function assign(person){
    const expires=new Date(Date.now()+40*86400000).toISOString();
    const batch=await access(lead,'draft',{project,profile,version,subject:person.id,teams:['crew'],expires});
    let [row]=batch.requests;
    for(const [reviewer,action] of [[lead,'submit'],[lead,'lead'],[productOwner,'owner']]){
      row=await access(reviewer,action,{id:row.id,expected:row.version});
    }
    assert.equal(row.status,'applying');
    await authority.sync();
    const matrix=await access(lead,'matrix',{project,subject:person.id});
    assert.equal(matrix.rights.filter(r=>r.request_id===row.id).length,4);
  }
  return {installation,project,options,authorityConfig,authority,login,link,assign,
    rp,pause:()=>transition('paused',3)};
}

export async function withIdentity(test,{beforeMigration}={}){
  return withAccounts(async lab=>test(await setup(lab)),{oidc:true,adapters:true,stablePorts:true,beforeMigration});
}
