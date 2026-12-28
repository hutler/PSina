import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {api} from './api-lab.mjs';
import {withAdapters} from './adapter-lab.mjs';
import {exchange} from './account-lab.mjs';
import {createClient} from '../examples/oidc/client.mjs';

await withAdapters(async ({lab,db,owner,artist,product,subject,project,a,b,write})=>{
  const lead=api(lab,owner),self=api(lab,artist),other=api(lab,product),guest=api(lab);
  const schema=JSON.parse((await exchange(lab.base+'/api/v1/openapi.json',lab.ca,'GET')).raw);
  assert.deepEqual(schema,JSON.parse(readFileSync('schemas/v1/openapi.json','utf8')));
  for (const [path,route] of Object.entries(schema.paths)) {
    if(route.get && !path.includes('{')) {
      if(path==='/workspace' || path==='/workspace/management'){
        assert.deepEqual(route.get.security,[{workspace:[]}]);
        const resource=path.slice(1)+(path.endsWith('/management')?'?project='+project:'');
        // Even a studio owner's ordinary account cookie is not a portal client.
        await lead(resource,undefined,403);
        continue;
      }
      const r=await lead(path.slice(1));
      if(path==='/whoami')assert.equal(r.data.id,owner.id);
      else assert.ok(Array.isArray(r.data.items));
    }
  }
  for(const statement of ['SELECT * FROM psina.api_receipts','SELECT * FROM psina.api_clients',
    "SELECT psina.api_policy('id',NULL,'people','{}')"])await assert.rejects(db.app.query(statement),{code:'42501'});
  await guest('whoami',undefined,401);
  await lead('whoami',undefined,403,{Origin:'https://third.example'});
  await lead('whoami',undefined,401,{'X-CSRF':'unrelated'});
  assert.equal((await lead('/api/v2/people',undefined,400)).reason,'version_unsupported');
  for(const query of ['limit=0','limit=101','limit=2&limit=1','offset=-1','actor_id=x'])
    await lead('people?'+query,undefined,400);
  const cli=lab.command('oidc-client','native','http://127.0.0.1/callback');
  const app=await createClient({issuer:lab.base,clientId:cli.client_id,ca:lab.ca,
    redirectUri:'http://127.0.0.1:41238/callback'});
  const attempt=await app.start();
  const response=await exchange(attempt.url,lab.ca,'GET',{Cookie:owner.client.cookie});
  const login=await app.finish(attempt,response.headers.location);
  await guest('whoami',undefined,401,{Authorization:'Bearer '+login.accessToken});
  const key=()=>({idempotency_key:randomUUID()});
  const create={id:'extra',name:'Additional',...key()};
  await lead('projects/create',JSON.stringify(create).replace('{','{"id":"other",'),400);
  await lead('projects/create',{...create,schema_version:2},400);
  await lead('projects/create',{...create,actor:owner.id},400);
  await self('projects/create',create,403);
  const created=await lead('projects/create',create);
  assert.deepEqual(await lead('projects/create',create),created);
  const page=await lead('projects?limit=1');
  assert.equal(page.data.next_offset,1);
  assert.notEqual(page.data.items[0].id,(await lead('projects?limit=1&offset=1')).data.items[0].id);
  assert.deepEqual((await self('projects?limit=1&search=Additional')).data,{items:[],next_offset:null});
  const profile='mixed';
  const rules=[a,b].map(s=>({product:'lode',installation_id:s.installation,...write,days:2}));
  const publish={project,profile,rules,expected_version:0,...key()};
  const published=await lead('profiles/publish',publish);
  assert.equal(published.data.version,1);
  await lead('profiles/publish',{...publish,...key()},409);
  const input={project,subject,profile,version:1,teams:[],expires:new Date(Date.now()+86400000).toISOString()};
  const counts=async()=> (await db.migrator.query(`SELECT (SELECT count(*) FROM psina.access_requests) AS requests,
    (SELECT count(*) FROM psina.api_receipts) AS receipts`)).rows[0];
  const before=await counts();
  const plan=await lead('requests/preview',input);
  assert.deepEqual(await counts(),before);
  assert.equal(plan.data.requests.length,2);
  assert.equal(plan.data.requests.filter(r=>!r.supported).length,1);
  const apply={...input,plan_hash:plan.data.plan_hash,...key()};
  await lead('requests/apply',{...apply,plan_hash:'0'.repeat(64)},409);
  await lead('requests/apply',{...apply,subject:owner.id},409);
  const [one,two]=await Promise.all([lead('requests/apply',apply,202),lead('requests/apply',apply,202)]);
  assert.deepEqual(one,two);
  assert.equal((await counts()).requests,'2');
  // Race the first commit with a duplicate on several distinct keys.
  // A transient error on either call must fail the test, even if a retry
  // could eventually find a receipt.
  const commits=new Set([one.request_id]);
  for(let n=0;n<4;n++) {
    const body={...apply,...key()};
    const [left,right]=await Promise.all([lead('requests/apply',body,202),lead('requests/apply',body,202)]);
    assert.deepEqual(left,right);
    assert.ok(!commits.has(left.request_id));
    commits.add(left.request_id);
    const saved=await counts();
    assert.equal(Number(saved.receipts)-Number(before.receipts),commits.size);
    assert.equal(Number(saved.requests)-Number(before.requests),2*commits.size);
  }
  const conflict=await lead('requests/apply',{...apply,teams:['other']},409);
  assert.equal(conflict.reason,'idempotency_mismatch');
  const card=one.data.requests.find(r=>r.status==='review');
  assert.ok(card && one.data.requests.some(r=>r.status==='unsupported'));
  const detail='requests/'+card.id;
  assert.equal((await self(detail,undefined,202)).data.id,card.id);
  for(const path of [detail,'requests/'+randomUUID(),'status/'+one.request_id]) {
    const hidden=await other(path,undefined,403);
    assert.equal(hidden.reason,'denied');
    assert.ok(!JSON.stringify(hidden).includes(card.id));
  }
  assert.deepEqual((await other('requests?limit=1&search='+card.id)).data,{items:[],next_offset:null});
  const deny={id:card.id,expected_version:card.version,...key()};
  await other('requests/deny',{...deny,expected_version:999},403);
  await self('requests/deny',deny,403);
  const denied=await lead('requests/deny',deny);
  assert.equal(denied.data.status,'denied');
  assert.deepEqual(await lead('requests/deny',deny),denied);
  await lead('requests/approve',{...deny,stage:'lead',...key()},409);
  const current=await lead('status/'+one.request_id);
  assert.equal(current.request_id,one.request_id);
  assert.ok(current.data.requests.some(r=>r.status==='denied'));
  assert.ok(!JSON.stringify(current).match(/credential_ref|local_role|link_id|map_id|password|token|actor_secret/));
  await db.migrator.query("UPDATE psina.sessions SET mfa=clock_timestamp()-interval '5 minutes' WHERE principal_id=$1",[owner.id]);
  assert.equal((await lead('requests/deny',deny,403)).reason,'mfa_required');
  console.log(JSON.stringify({A08:'api',operations:Object.keys(schema.paths).length,concurrent:one.request_id,
    concurrentPairs:commits.size,denied:denied.request_id,hidden:'indistinguishable',pagination:'scoped',stale:409,previewWrites:0}));
});
