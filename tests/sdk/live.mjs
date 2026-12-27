// Trusted studio fixture provisions the prerequisites. Product code is loaded
// from npm's isolated, offline installation. No core DB handle crosses that boundary.
import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID,X509Certificate} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {readFileSync,writeFileSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as delay} from 'node:timers/promises';
import {withLifecycle} from '../extensions/lifecycle.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {access} from '../../scripts/access-lab.mjs';
import {createPortal} from '../../activity/portal.mjs';

const root=join(process.env.RUNNER_TEMP,'integrator');
const pkg=join(root,'node_modules/@psina/extensions');
const {serve}=await import(pathToFileURL(join(pkg,'example/server.mjs')));
const {remoteSource,createJournal}=await import(pathToFileURL(join(pkg,'src/index.mjs')));
const project='tide',target={object_type:'article',object_id:'readme',operation:'article.read'};
const fresh=()=>({idempotency_key:randomUUID()});
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const fingerprint=cert=>sha(new X509Certificate(cert).raw);
const getCookie=r=>r.headers['set-cookie'][0].split(';')[0];
let phase='setup';

export async function start(ctx,installation,name,cleanup){
  phase='prepare-'+installation;
  const {lab,admin,lead,product,artist}=ctx;
  const managed=!!name;
  const pem=n=>readFileSync(join(lab.db.root,'tls',n+'.pem'));
  const save=data=>{
    const f=join(lab.db.root,randomUUID());
    writeFileSync(f,data,{mode:0o600,flag:'wx'});
    return f;
  };
  const secret=randomBytes(32);
  let reader=true;
  const accepts=row=>row.local_project==='p0' && row.local_role==='reader' &&
    row.operation===target.operation && row.object_id===target.object_id && row.object_type==='article';
  const adapter=managed?{origin:lab.adapterBase,ca:lab.ca,cert:pem(name+'-cert'),key:pem(name+'-key'),
    file:join(lab.db.root,installation+'.sqlite'),accepts,
    authorize:row=>reader && row.principal_id===artist.id && row.local_id==='42'}:undefined;
  const app=await serve({host:'127.0.0.2',port:0,cert:pem('cert'),key:pem('key'),secret,adapter,
    studio:'tide',project,installation,database:join(lab.db.root,installation+'-wiki.sqlite'),
    localId:subject=>subject===artist.id?'42':null,
    description:readFileSync(join(pkg,'vendor/schemas/extensions',managed?'wiki.json':'login.json'))});
  cleanup.push(()=>app.close());
  const proof=save(secret),file=save(JSON.stringify({...app.target,ca_file:lab.caFile,probe_secret_file:proof}));
  let pair;
  try{
    const reply=await promisify(execFile)(lab.service,['extension-prepare',lab.migration,file],
      {windowsHide:true,timeout:20000,maxBuffer:16384});
    pair=JSON.parse(reply.stdout);
  }finally{unlinkSync(proof);unlinkSync(file);secret.fill(0);}
  await app.connect({issuer:lab.base,ca:lab.ca,clientId:pair.client_id,clientSecret:pair.client_secret});
  const route='extensions/installations/'+installation+'/';
  async function transition(state,expected_version){
    const body={expected_version,state,permissions:managed?['article.read']:[],audience:'team'};
    const {data}=await admin(route+'plan',body);
    const apply={...body,plan_digest:data.plan_digest,...fresh()};
    await admin(route+'apply',apply,data.approval_required?202:200);
    if(data.approval_required)await lead(route+'apply',{...apply,...fresh()});
    const result=await admin(route+'status',{});
    assert.equal(result.data.state,state);
  }
  phase='register-'+installation;
  await admin('extensions/installations',{installation,owner:product.id,project,local_project:'p0',
    audience:'team',targets:managed?[{...target,local_role:'reader'}]:[],...fresh()});
  if(managed)await app.access.probe();
  else assert.equal(app.access,undefined);
  await transition('verified',1);
  await transition('active',2);
  phase='sync-'+installation;
  if(managed)await app.access.sync();
  let cookie;
  const read=(path='/',current=cookie)=>exchange(app.origin+path,lab.ca,'GET',current?{Cookie:current}:{});
  async function login(person=artist){
    phase='login-'+installation;
    const go=await read('/',null);
    assert.equal(go.status,303);
    const url=new URL(go.headers.location);
    assert.ok(url.origin===lab.base && url.searchParams.get('client_id')===pair.client_id);
    const code=await exchange(url,lab.ca,'GET',{Cookie:person.client.cookie});
    if(person.id!==artist.id){assert.equal(code.status,403);return;}
    assert.ok([302,303].includes(code.status) && code.headers.location.startsWith(app.origin+'/callback?'));
    const callback=()=>exchange(code.headers.location,lab.ca,'GET',{Cookie:getCookie(go)});
    const success=await callback();
    assert.equal(success.status,303);
    assert.equal((await callback()).status,403);
    cookie=getCookie(success);
    const result=await read();
    assert.equal(result.status,200);
    return JSON.parse(result.raw);
  }
  async function grant(){
    phase='prove-'+installation;
    const post=async(action,body={})=>{
      const r=await artist.client.post('adapter',{action,installation,...body});
      assert.equal(r.status,200);
      return r.body;
    };
    const {id,challenge}=await post('begin-link');
    await app.access.prove({id,challenge,local_id:'42'});
    await post('consent',{id,local_id:'42',accept:true});
    await app.access.activate({id,local_id:'42',receipt_id:randomUUID()});
    phase='grant-'+installation;
    const profile=randomUUID(),expires=new Date(Date.now()+86400000).toISOString();
    const rules=[{...target,product:'studio.wiki',installation_id:installation,days:2}];
    const {version}=await access(ctx.owner,'publish',{project,profile,expected:0,rules});
    const batch=await access(ctx.owner,'draft',{project,profile,version,subject:artist.id,teams:[],expires});
    let [row]=batch.requests;
    for(const [actor,action] of [[ctx.owner,'submit'],[ctx.owner,'lead'],[product,'owner']])
      row=await access(actor,action,{id:row.id,expected:row.version});
    assert.equal(row.status,'applying');
    const synced=await app.access.sync();
    assert.equal(synced.assignments.length,1);
  }
  async function disable(){
    phase='disable-'+installation;
    await transition('paused',3);
    if(managed)assert.equal((await app.access.sync()).assignments.length,0);
    for(let i=0;i<100;i++){
      if(!(await admin(route+'status',{})).data.waiting)break;
      await delay(150);
    }
    await transition('disabled',4);
    assert.notEqual((await read()).status,200);
  }
  async function source(readerName='d'){
    const host='127.0.0.1';
    const listener=await app.wiki.listen({protocol:'1.1.0',host,port:0,cert:pem('cert'),key:pem('key'),
      ca:pem('adapter-ca'),clientFingerprint:fingerprint(pem(readerName+'-cert'))});
    cleanup.push(()=>listener.close());
    const remote=remoteSource({origin:'https://'+host+':'+listener.port,binding:app.wiki.binding,
      cert:pem(readerName+'-cert'),key:pem(readerName+'-key'),ca:lab.ca,serverFingerprint:fingerprint(pem('cert'))});
    cleanup.push(()=>remote.close());
    return remote;
  }
  return {login,grant,read,disable,source,installation,wiki:app.wiki,
    sync:()=>app.access.sync(),local:value=>{reader=value;}};
}

async function trial(ctx){
  const cleanup=[];
  try{
    const minimal=await start(ctx,'intro',null,cleanup);
    assert.deepEqual(await minimal.login(),{signedIn:true});
    await minimal.login(ctx.north);
    await minimal.disable();
    const a=await start(ctx,'wiki-a','a',cleanup);
    const b=await start(ctx,'wiki-b','b',cleanup);
    const one={id:'readme',title:'Редакция А'},two={id:'readme',title:'Редакция Б'};
    a.wiki.put(one);b.wiki.put(two);
    assert.deepEqual(await a.login(),[]);
    assert.deepEqual(await b.login(),[]);
    const path='/activity/readme';
    assert.equal((await a.read(path)).status,403);
    await a.grant();
    assert.deepEqual(JSON.parse((await a.read(path)).raw),one);
    assert.equal((await b.read(path)).status,403);
    await b.grant();
    assert.deepEqual(JSON.parse((await b.read(path)).raw),two);
    phase='events';
    const db=new DatabaseSync(':memory:');
    cleanup.push(()=>db.close());
    const journal=createJournal(db);
    const sources=[await a.source(),await b.source()];
    for(const source of sources)await source.pull(journal);
    const portal=createPortal({journal,sources});
    const subject={studio:'tide',person:ctx.artist.id,project,installations:['wiki-a','wiki-b'],
      session:randomUUID(),live:()=>true};
    const page=()=>portal.page(subject,{source:'wiki'});
    const both=await page();
    assert.equal(both.total,2);
    assert.ok(!JSON.stringify(both).includes('Редакция'));
    const actions=await Promise.all(both.items.map(i=>portal.open(subject,i.id)));
    assert.deepEqual(actions.map(v=>v.installation).sort(),subject.installations);
    assert.ok(actions.every(v=>v.path===path));
    const jump=both.items[actions.findIndex(v=>v.installation==='wiki-a')].id;
    a.local(false);
    assert.equal((await page()).total,1);
    await assert.rejects(portal.open(subject,jump));
    assert.equal((await a.read(path)).status,403);
    a.local(true);
    phase='rotation';
    const kid=ctx.lab.key('stage').kid;
    await delay(5100);
    assert.equal(ctx.lab.key('activate',kid).kid,kid);
    assert.deepEqual(await b.login(),[two]);
    await a.disable();
    assert.equal((await page()).total,1);
    assert.deepEqual(JSON.parse((await b.read(path)).raw),two);
    b.wiki.remove(two.id);
    await sources[1].pull(journal);
    assert.equal((await page()).total,0);
    assert.equal((await b.read(path)).status,403);
    return {login:true,managed:2,localDeny:true,mtls:true,portal:true,rotation:true,
      disabled:1,isolated:true,deleted:true,callbackReplayDenied:true};
  }finally{for(const close of cleanup.reverse())await close();}
}
if(process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url)try{
  const result=await withLifecycle(trial);
  const evidence={commit:process.env.GITHUB_SHA,run:process.env.GITHUB_RUN_ID,...result};
  writeFileSync(join(process.env.RUNNER_TEMP,'a22/wiki.json'),JSON.stringify(evidence)+'\n');
  console.log(JSON.stringify(evidence));
}catch(e){
  const frames=[...String(e.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,8).map(m=>m[1]+':'+m[2]);
  const status=n=>Number.isSafeInteger(n)?n:undefined;
  console.error(JSON.stringify({phase,frames,actual:status(e.actual),expected:status(e.expected)}));
  process.exitCode=1;
}
