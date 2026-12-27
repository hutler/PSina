// Operator-side test harness only. The participant receives methods and
// scoped credentials, never the setup fixture, actor cookies or SQL handles.
import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {execFile} from 'node:child_process';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {promisify} from 'node:util';
import {readFileSync,writeFileSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {withLifecycle} from '../extensions/lifecycle.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {access} from '../../scripts/access-lab.mjs';

const root=join(process.env.RUNNER_TEMP,'integrator');
const participant=await import(pathToFileURL(join(root,'participant.mjs')));
const project='tide',localId='42',host='127.0.0.2';
const target={object_type:'article',object_id:'readme',operation:'article.read'};
const fresh=()=>({idempotency_key:randomUUID()});
const sha=data=>createHash('sha256').update(data).digest('hex');
let stage='setup';

async function exercise({lab,admin,lead,owner,product,artist}){
  const before=sha(readFileSync(lab.service));
  const sites=new Map(),history=[];
  const hosts={intro:null,'wiki-a':'a','wiki-b':'b'};
  const pem=n=>readFileSync(join(lab.db.root,'tls',n+'.pem'));
  const save=data=>{
    const f=join(lab.db.root,randomUUID());
    writeFileSync(f,data,{mode:0o600,flag:'wx'});
    return f;
  };
  let rotated=false;
  async function site(id){
    assert.ok(Object.hasOwn(hosts,id) && !sites.has(id));
    const name=hosts[id];
    const listener=createServer();
    listener.listen(0,host);
    await once(listener,'listening');
    const port=listener.address().port;
    await new Promise(ok=>listener.close(ok));
    const secret=randomBytes(32);
    sites.set(id,{name,origin:'https://'+host+':'+port,secret:Buffer.from(secret)});
    return {id,studio:project,project,host,port,cert:pem('cert'),key:pem('key'),ca:Buffer.from(lab.ca),
      issuer:lab.base,description:readFileSync('schemas/extensions/'+(name?'wiki':'login')+'.json'),secret,
      subject:artist.id,localId,localProject:'p0',...(name?{adapterOrigin:lab.adapterBase,
        adapterCert:pem(name+'-cert'),adapterKey:pem(name+'-key'),adapterFile:join(root,id+'.db'),
        database:join(root,id+'-articles.db')}:{})};
  }
  async function prepare(id,config){
    const s=sites.get(id);
    assert.ok(s && !s.clientId && s.origin===config.origin && config.installation===id);
    const proof=save(s.secret),input=save(JSON.stringify({...config,probe_secret_file:proof,ca_file:lab.caFile}));
    try{
      const answer=await promisify(execFile)(lab.service,['extension-prepare',lab.migration,input],
        {timeout:20000,windowsHide:true,maxBuffer:16384});
      const {client_id:clientId,client_secret:clientSecret}=JSON.parse(answer.stdout);
      await admin('extensions/installations',{installation:id,owner:product.id,project,local_project:'p0',
        audience:'team',targets:s.name?[{...target,local_role:'reader'}]:[],...fresh()});
      s.clientId=clientId;
      return {clientId,clientSecret};
    }finally{unlinkSync(proof);unlinkSync(input);s.secret.fill(0);}
  }
  const route=id=>'extensions/installations/'+id+'/';
  async function state(id,state,expected_version){
    const body={expected_version,state,permissions:sites.get(id).name?['article.read']:[],audience:'team'};
    const {data}=await admin(route(id)+'plan',body);
    const apply={...body,plan_digest:data.plan_digest,...fresh()};
    await admin(route(id)+'apply',apply,data.approval_required?202:200);
    if(data.approval_required)await lead(route(id)+'apply',{...apply,...fresh()});
    const result=await admin(route(id)+'status',{});
    assert.equal(result.data.state,state);
  }
  async function post(id,action,change={}){
    const r=await artist.client.post('adapter',{action,installation:id,...change});
    assert.equal(r.status,200);
    return r.body;
  }
  async function grant(id){
    const profile=randomUUID(),expires=new Date(Date.now()+86400000).toISOString();
    const rules=[{...target,product:'studio.wiki',installation_id:id,days:2}];
    const {version}=await access(owner,'publish',{project,profile,expected:0,rules});
    const batch=await access(owner,'draft',{project,profile,version,subject:artist.id,teams:[],expires});
    let [row]=batch.requests;
    for(const [actor,action] of [[owner,'submit'],[owner,'lead'],[product,'owner']])
      row=await access(actor,action,{id:row.id,expected:row.version});
    assert.equal(row.status,'applying');
  }
  async function login(id){
    const s=sites.get(id),jar=new Map();
    const get=async path=>{
      const url=new URL(path,s.origin);
      assert.equal(url.origin,s.origin);
      const response=await exchange(url,lab.ca,'GET',{Cookie:[...jar.values()].join('; ')});
      for(const line of response.headers['set-cookie']??[]){
        const pair=line.split(';')[0];
        assert.ok(/;\s*secure\b/i.test(line) && /;\s*httponly\b/i.test(line));
        jar.set(pair.split('=')[0],pair);
      }
      return response;
    };
    const go=await get('/');
    const auth=new URL(go.headers.location);
    assert.ok([302,303].includes(go.status) && auth.origin===lab.base && auth.pathname==='/oidc/authorize' &&
      auth.searchParams.get('client_id')===s.clientId);
    const callback=await exchange(auth,lab.ca,'GET',{Cookie:artist.client.cookie});
    assert.ok([302,303].includes(callback.status));
    const done=await get(callback.headers.location);
    assert.ok([302,303].includes(done.status) && new URL(done.headers.location,s.origin).origin===s.origin);
    const browser=Object.freeze({async get(path){
      const res=await get(path);
      return {status:res.status,data:res.status===200?JSON.parse(res.raw):null};
    }});
    assert.equal((await browser.get('/')).status,200);
    s.browser=browser;
    return browser;
  }
  const operations={site,prepare,login,grant,
    async activate(id){await state(id,'verified',1);await state(id,'active',2);},
    begin:id=>post(id,'begin-link'),
    consent:(id,linkId)=>post(id,'consent',{id:linkId,local_id:localId,accept:true}).then(()=>undefined),
    async rotate(){
      assert.ok(!rotated);
      const key=lab.key('stage').kid;
      await delay(5100);
      assert.equal(lab.key('activate',key).kid,key);
      rotated=true;
    },
    pause:id=>state(id,'paused',3),
    async disable(id){
      for(let i=0;i<120;i++){
        if(!(await admin(route(id)+'status',{})).data.waiting)break;
        await delay(150);
      }
      await state(id,'disabled',4);
      assert.notEqual((await sites.get(id).browser.get('/')).status,200);
    }
  };
  const studio=Object.freeze(Object.fromEntries(Object.entries(operations).map(([name,fn])=>[name,async(...args)=>{
    stage=name;
    const value=await fn(...args);
    history.push({name,site:args[0],afterRotation:rotated});
    stage='participant';
    return value;
  }])));
  const result=await participant.run(studio);
  stage='review';
  for(const id of Object.keys(hosts)){
    for(const name of (hosts[id]?['activate','begin','consent','grant','login']:['activate','login']))
      assert.ok(history.some(row=>row.site===id && row.name===name));
  }
  assert.ok(rotated && history.some(row=>row.name==='login' && row.afterRotation));
  assert.equal(history.filter(r=>r.name==='disable' && hosts[r.site]).length,1);
  assert.equal(before,sha(readFileSync(lab.service)));
  // Permit only bounded boolean/integer evidence from the participant.
  assert.ok(result.ok && Object.values(result.checks).every(v=>v===true));
  const metrics=Object.fromEntries(Object.entries({...result,...result.checks}).filter(([k,v])=>/^[a-zA-Z_]{1,48}$/.test(k) &&
    (typeof v==='boolean' || Number.isSafeInteger(v))));
  return {test:'T225',commit:process.env.GITHUB_SHA,participant:sha(readFileSync(join(root,'participant.mjs'))),
    history,metrics,coreUnchanged:true};
}
try{
  const result=await withLifecycle(exercise);
  writeFileSync(join(process.env.RUNNER_TEMP,'a22/participant.json'),JSON.stringify(result)+'\n');
  console.log(JSON.stringify(result));
}catch(error){
  const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,8).map(m=>m[1]+':'+m[2]);
  const n=v=>Number.isSafeInteger(v)?v:undefined;
  const reason=/^participant_[a-zA-Z_-]{1,32}$/.test(error.message)?error.message:undefined;
  console.error(JSON.stringify({stage,reason,frames,actual:n(error.actual),expected:n(error.expected)}));
  process.exitCode=1;
}
