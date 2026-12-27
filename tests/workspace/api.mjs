// Exercise the issuer and the separate BFF independently. Assertions never
// serialize cookies, bearer tokens, callback URLs or private response bodies.
import assert from 'node:assert/strict';
import {createHash, randomUUID} from 'node:crypto';
import {join} from 'node:path';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {createClient} from '../../examples/oidc/client.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {withWorkspace} from './lab.mjs';

let stage = 'prepare';
const check = value => assert.ok(value,stage);
const hash = file => createHash('sha256').update(readFileSync(file)).digest('hex');
const fields = ['id','product','name','description','state','template','can_open'].sort();
const key = () => ({idempotency_key:randomUUID()});
async function run({lab,people,first,second,portal}) {
  const {anna,ilya,newstaff,admin,lead} = people;
  const before = hash(lab.service);
  const redirectUri='https://localhost:45899/callback';
  const registration = lab.command('oidc-client','workspace',redirectUri,'https://localhost:45899/backchannel');
  const rp = await createClient({issuer:lab.base,ca:lab.ca,redirectUri,
    clientId:registration.client_id,clientSecret:registration.client_secret});
  async function login(person) {
    const attempt = await rp.start();
    const res = await exchange(attempt.url,lab.ca,'GET',{Cookie:person.client.cookie});
    check([302,303].includes(res.status));
    const {accessToken,claims} = await rp.finish(attempt,res.headers.location);
    check(claims.sub===person.id);
    return accessToken;
  }
  async function call(token,route='workspace',expected=200,body) {
    const method=body ? route==='workspace/preferences'?'PUT':'POST' : 'GET';
    const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
    const res=await exchange(lab.base+'/api/v1/'+route,lab.ca,method,headers,body&&JSON.stringify(body));
    assert.equal(res.status,expected,stage+' '+route);
    assert.equal(res.headers['cache-control'],'no-store');
    const result=JSON.parse(res.raw);
    if(expected>=400)assert.deepEqual(result.data,{});
    check(!/client_secret|access_token|private.key|password|__Host-|authorization|csrf/i.test(res.raw));
    return result;
  }

  stage='isolation';
  const employee=await login(ilya),manager=await login(lead),operator=await login(admin);
  const other=await login(anna), empty=await login(newstaff);
  const tide='workspace?project=tide', north='workspace?project=north';
  const control='workspace/management?project=tide';
  check(!(await call(empty)).data.projects.length);
  await call(empty,tide,403);
  await call(employee,north,403);
  await call(employee,control,403);
  await call(manager,control,403);
  const services=(await call(operator,control)).data.services;
  assert.deepEqual(services.map(s=>s.id),['wiki-one','wiki-two']);
  const view=(await call(employee,tide)).data;
  check(!/wiki-one|north-chat|publisher|grants|sessions|origin/.test(JSON.stringify(view)));
  assert.deepEqual(view.cards.map(x=>x.id),['wiki-two']);
  assert.deepEqual(Object.keys(view.cards[0]).sort(),fields);
  const visible=(await call(manager,tide)).data;
  assert.deepEqual(visible.cards.map(x=>x.id),['wiki-one','wiki-two']);
  check(visible.cards[0].name!==visible.cards[1].name);
  assert.deepEqual((await call(other,north)).data.cards.map(x=>x.id),['north-chat']);
  check(!(await call(other)).data.project);
  await call(employee,'whoami',401);
  await call(await second.login(ilya),tide,401);
  await call(employee,'workspace?project=tide&project=north',400);
  await call(employee,'workspace?subject='+anna.id,400);
  await call(employee,'workspace/extensions/installations/wiki-one/status',403,{});
  await call(operator,'workspace/extensions/installations/wiki-one/status',200,{});

  stage='transitions';
  const open=(token,installation,code,extra={})=>call(token,'workspace/open',code,
    {installation,project:'tide',...extra});
  await open(employee,'wiki-one',403);
  await open(employee,'wiki-two',400,{url:'https://unapproved.invalid/'});
  check((await open(manager,'wiki-one',200)).data.url===first.origin+'/');
  await first.transition('active',{audience:'team'});
  await first.sync();
  check((await open(employee,'wiki-one',200)).data.url===first.origin+'/');
  stage='personal-layout';
  const prefs='workspace/preferences';
  const edit={project:'tide',expected_version:0,order:['wiki-two','wiki-one'],hidden:['wiki-one'],...key()};
  const [a,b]=await Promise.all([call(employee,prefs,200,edit),call(employee,prefs,200,edit)]);
  check(a.request_id===b.request_id && a.data.version===1);
  const {rows}=await lab.db.migrator.query(`SELECT h.request_id,h.actor_id,h.details
    FROM psina.extension_history h JOIN psina.extension_outbox USING(request_id)
    WHERE h.operation='workspace/preferences'`);
  assert.deepEqual(rows,[{request_id:a.request_id,actor_id:ilya.id,
    details:{studio:'tide',project:'tide',version:1}}]);
  await call(employee,prefs,409,{...edit,hidden:[]});
  await call(employee,prefs,409,{...edit,...key()});
  await call(employee,prefs,403,{...edit,...key(),expected_version:1,order:['north-chat'],hidden:[]});
  await call(employee,prefs,400,{...edit,...key(),expected_version:1,order:['wiki-one','wiki-one']});
  assert.deepEqual((await call(employee)).data.preferences,a.data);
  assert.deepEqual((await call(other,tide)).data.preferences.hidden,[]);
  await open(employee,'wiki-one',200);
  const renewed=await login(ilya);
  assert.deepEqual((await call(renewed)).data.preferences,a.data);
  await first.transition('paused');
  await open(renewed,'wiki-one',403);
  await call(renewed,prefs,403,edit);
  check(!JSON.stringify((await call(renewed,tide)).data).includes('wiki-one'));
  const reset=await call(renewed,prefs,200,{project:'tide',expected_version:1,order:[],hidden:[],...key()});
  assert.deepEqual(reset.data,{version:2,order:['wiki-two'],hidden:[]});

  stage='bff';
  assert.equal((await exchange(portal.origin+'/login',lab.ca,'GET',{'Sec-Fetch-Site':'cross-site'})).status,403);
  const begin=await exchange(portal.origin+'/login',lab.ca,'GET');
  check(begin.status===303 && begin.headers.location.startsWith(lab.base+'/oidc/authorize?'));
  const bind=begin.headers['set-cookie'][0].split(';')[0];
  const auth=await exchange(begin.headers.location,lab.ca,'GET',{Cookie:ilya.client.cookie});
  check(auth.headers.location.startsWith(portal.origin+'/callback?'));
  const cb=cookie=>exchange(auth.headers.location,lab.ca,'GET',{Cookie:cookie});
  assert.equal((await cb('wrong=1')).status,401);
  const done=await cb(bind);
  check(done.status===303 && done.headers.location==='/');
  assert.equal((await cb(bind)).status,401);
  const header=done.headers['set-cookie'][0];
  check(header.startsWith('__Host-psina-workspace=') && ['HttpOnly','Secure','SameSite=Lax','Path=/'].every(k=>header.includes(k)));
  const headers={Cookie:header.split(';')[0],'X-PSina':'1'};
  const base=portal.origin+'/api/v1/workspace';
  const page=await exchange(base,lab.ca,'GET',headers);
  check(page.status===200 && page.headers['cache-control']==='no-store');
  const {csrf,data}=JSON.parse(page.raw);
  check(csrf && data.person.id===ilya.id && !page.raw.includes(portal.secret) && !page.raw.includes(renewed));
  const command=(extra,body)=>exchange(base+'/open',lab.ca,'POST',
    {...headers,Origin:portal.origin,'Content-Type':'application/json',...extra},JSON.stringify(body));
  const request={project:'tide',installation:'wiki-two'};
  assert.equal((await command({},request)).status,403);
  assert.equal((await command({'X-CSRF':csrf,Origin:lab.base},request)).status,403);
  assert.equal((await command({'X-CSRF':csrf},{...request,url:'https://unapproved.invalid'})).status,400);
  const launch = async () => {
    const response = await command({'X-CSRF':csrf},request);
    assert.equal(response.status,200);
    const path = JSON.parse(response.raw).data.url;
    check(/^\/go\/[A-Za-z0-9_-]{43}$/.test(path));
    return () => exchange(portal.origin+path,lab.ca,'GET',{Cookie:headers.Cookie});
  };
  const go = await launch();
  const accepted = await go();
  check(accepted.status===303 && accepted.headers.location===second.origin+'/');
  assert.equal((await go()).status,403);
  const delayed = await launch();
  await second.transition('paused');
  assert.equal((await delayed()).status,403);
  assert.equal((await exchange(base,lab.ca,'GET',{...headers,'X-CSRF':'stale'})).status,401);
  stage='session-end';
  assert.equal((await ilya.client.post('logout')).status,200);
  await call(employee,'workspace',401);
  await call(renewed,'workspace',401);
  assert.equal((await exchange(base,lab.ca,'GET',headers)).status,401);
  check(before===hash(lab.service));
  return {test:'T182–T185',commit:process.env.GITHUB_SHA,os:process.platform,binarySha256:before,
    roles:5,projects:2,installations:3,isolated:true,duplicateReceipts:0,layoutEvents:1,hiddenStillAllowed:true,
    staleReplayDenied:true,untrustedTargetsDenied:true,lateNavigationDenied:true,logoutDenied:true};
}
try {
  const report=JSON.stringify(await withWorkspace(run));
  console.log(report);
  if(process.env.RUNNER_TEMP){
    const dir=join(process.env.RUNNER_TEMP,'a18');
    mkdirSync(dir,{recursive:true});
    writeFileSync(join(dir,'api.json'),report+'\n',{flag:'wx'});
  }
}catch(e){
  const frames=[...String(e.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,5).map(x=>x[1]+':'+x[2]);
  const safe=x=>Number.isSafeInteger(x)?x:undefined;
  console.error(JSON.stringify({stage,frames,code:/^[\w-]{1,30}$/.test(e.code)?e.code:'failed',
    actual:safe(e.actual),expected:safe(e.expected)}));
  process.exitCode=1;
}
