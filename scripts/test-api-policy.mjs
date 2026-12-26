import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { withAccess, artist3d, grantArtist, adapterResult } from './access-lab.mjs';
import { withAdapters } from './adapter-lab.mjs';
import { createSigner } from '../examples/adapter/proof.mjs';

// The production gateway authenticates the session. Exercise only its internal
// policy here, with the identities and sessions issued by the real HTTPS lab.
function policy(db) {
  return async (person,op,body={},sessionOwner=person) => {
    const {rows:[row]} = await db.migrator.query(`SELECT psina.api_policy(
      $1,(SELECT id FROM psina.sessions WHERE principal_id=$2 LIMIT 1),$3,$4) AS data`,
    [person.id,sessionOwner.id,op,body]);
    return row.data;
  };
}
const version = request => ({id:request.id,expected_version:request.version});
const stale = {message:'stale_version'};
const invalid = {message:'invalid_request'};

await withAccess(async lab => {
  const {db,owner,artist,product,north,successor} = lab;
  const api = policy(db);
  const sql = (text,...args) => db.migrator.query(text,args);
  const requestCount = async () => (await sql(`SELECT
      (SELECT count(*) FROM psina.access_requests) AS requests,
      (SELECT count(*) FROM psina.access_decisions) AS decisions,
      (SELECT count(*) FROM psina.auth_events) AS events`)).rows[0];
  await assert.rejects(db.app.query("SELECT psina.api_policy('id',NULL,'people','{}')"),{code:'42501'});
  assert.equal(await api(owner,'whoami',{},artist),null);
  const identity = await api(owner,'whoami');
  assert(identity.owner && identity.lead && identity.id===owner.id);
  assert.equal((await api(product,'whoami')).product_owner,true);
  assert.deepEqual((await api(owner,'projects')).map(p=>p.id),['tide']);
  assert.deepEqual((await api(north,'projects')).map(p=>p.id),['north']);
  assert.deepEqual(await api(artist,'teams'),[]);
  assert.deepEqual(await api(owner,'teams',{search:'Polar'}),[]);
  assert.deepEqual(await api(north,'teams',{project:'tide'}),[]);
  assert.deepEqual(await api(north,'links',{subject:artist.id}),[]);
  assert.deepEqual(await api(artist,'sessions',{subject:owner.id}),[]);
  assert.equal((await api(owner,'sessions'))[0].current,true);
  assert.equal(await api(artist,'projects/create',{id:'new',name:'New'}),null);
  assert.equal((await api(owner,'projects/create',{id:'new',name:'New'})).version,1);
  assert.equal((await api(owner,'teams/create',{id:'new-team',name:'Alpha',project:'new'})).version,1);

  const project='tide', profile='api-artist';
  const publish={project,profile,expected_version:0,rules:[artist3d.read,artist3d.tasks,artist3d.summary]};
  assert.equal((await api(owner,'profiles/publish',publish)).version,1);
  await assert.rejects(api(owner,'profiles/publish',publish),stale);
  assert.equal(await api(north,'profiles/publish',publish),null);
  await sql("UPDATE psina.links SET status='disabled',version=version+1 WHERE id='shnir-artist'");
  const input={project,profile,version:1,subject:artist.id,teams:['env'],
    expires:new Date(Date.now()+86400000).toISOString()};
  const counts=await requestCount();
  assert.equal(await api(north,'requests/preview',input),null);
  assert.equal(await api(artist,'requests/preview',input),null);
  await assert.rejects(api(owner,'requests/preview',{...input,teams:['env','env']}),invalid);
  await assert.rejects(api(owner,'requests/preview',{...input,actor:north.id}),invalid);
  const initial=await api(owner,'requests/preview',input);
  assert.match(initial.plan_hash,/^[0-9a-f]{64}$/);
  assert.deepEqual(await api(owner,'requests/preview',input),initial);
  assert.deepEqual(await requestCount(),counts);
  assert.equal(initial.requests.find(x=>x.installation_id==='shnir').reason,'link_required');
  assert.equal(initial.requests.find(x=>x.installation_id==='potaskuha').supported,false);
  assert.equal(initial.requests.find(x=>x.installation_id==='lode').added[0].operation,'path.read');
  await sql("UPDATE psina.access_targets SET local_role=local_role WHERE installation_id='lode'");
  await assert.rejects(api(owner,'requests/apply',{...input,plan_hash:initial.plan_hash}),stale);
  assert.deepEqual(await requestCount(),counts);
  const {plan_hash}=await api(owner,'requests/preview',input);
  assert.notEqual(plan_hash,initial.plan_hash);
  await assert.rejects(api(owner,'requests/apply',{...input,teams:['qa'],plan_hash}),stale);
  const applied=await api(owner,'requests/apply',{...input,plan_hash});
  assert.equal(applied.requests.length,3);
  const find = id => applied.requests.find(r=>r.installation_id===id);
  assert.equal(find('shnir').status,'draft');
  assert.equal(find('shnir').reason,'link_required');
  assert.equal(find('potaskuha').status,'unsupported');
  const review = find('lode');
  assert.deepEqual(review.actions,['lead','deny']);
  const target={id:review.id};
  assert.equal(await api(product,'requests/get',target),null);
  assert.equal(await api(north,'requests/get',target),null);
  assert.equal(await api(north,'requests/deny',{...target,expected_version:777}),null);
  await assert.rejects(api(owner,'requests/deny',{...target,expected_version:777}),stale);
  assert.equal(await api(artist,'requests/approve',{...version(review),stage:'lead'}),null);
  const lead=await api(owner,'requests/approve',{...version(review),stage:'lead'});
  assert.deepEqual((await api(product,'requests/get',target)).actions,['owner','deny']);
  const confirmed=await api(product,'requests/approve',{...version(lead),stage:'owner'});
  assert.equal(confirmed.status,'applying');
  await adapterResult(lab,confirmed,'confirmed');
  const card=await api(owner,'requests/get',target);
  assert.equal(card.status,'confirmed');
  assert.deepEqual(card.decisions.map(d=>d.outcome),['draft','review','review','applying','confirmed']);
  assert.equal((await api(owner,'rights'))[0].request_id,review.id);
  assert.equal((await api(artist,'links')).find(l=>l.installation_id==='shnir').reason,'link_inactive');
  assert.deepEqual((await api(artist,'teams')).map(t=>t.id),['env']);
  assert.deepEqual((await api(owner,'requests',{project:'north'})),[]);
  const before = await api(owner,'requests');
  const privateBatch=await grantArtist(lab,{project:'north',teams:['polar']});
  assert.deepEqual(await api(owner,'requests'),before);
  assert.deepEqual(await api(owner,'requests',{search:privateBatch.requests[0].id}),[]);
  assert.deepEqual(await api(owner,'audit',{project:'north'}),[]);
  for (const op of ['people','teams','projects','profiles','requests','installations','links',
    'sessions','grants','audit','rights','executors']) {
    const data=await api(artist,op);
    assert.ok(Array.isArray(data),op);
    assert.doesNotMatch(JSON.stringify(data),/local-artist|fixture-lode|"(credential_ref|local_id|challenge|verifier|csrf|password_hash|link_id|map_id|public_key|preview|access_hash|fingerprint|params)":/);
  }
  assert.equal((await api(owner,'requests/revoke',version(card))).status,'revoking');
  assert.deepEqual(await api(owner,'rights'),[]);
  const second=await api(owner,'requests/preview',input);
  const secondBatch=await api(owner,'requests/apply',{...input,plan_hash:second.plan_hash});
  const another=secondBatch.requests.find(x=>x.installation_id==='lode');
  assert.equal((await api(owner,'requests/deny',version(another))).status,'denied');
  console.log(JSON.stringify({apiPolicy:'ok',lists:12,previewWrites:0,stalePlan:'rejected',
    partial:['draft','unsupported','review'],scope:'isolated'}));
});

await withAdapters(async ({db,owner,artist,product,project,request,a,read}) => {
  const api=policy(db);
  await request('reports',read,[a]);
  await a.client.sync();
  await a.client.sync();
  const signer=createSigner();
  const {body:agent}=await artist.client.post('machine',{action:'register',kind:'agent',
    owner:artist.id,public_key:signer.public_key});
  const {executor_id,version,challenge}=agent;
  const installation=a.installation;
  const proof=signer.sign({action:'prove-key',installation,executor_id,version,challenge});
  assert.equal((await a.send({action:'machine',proof})).ok,true);
  const scope={installation,project_id:project,...read};
  const command={executor_id,version,idempotency_key:randomUUID(),confirm:true};
  await assert.rejects(api(artist,'grants/issue',{...command,
    targets:[{...scope,params:{token:'not-a-revision'}}]}),invalid);
  const params={revision:7};
  const incorrect={...command,version:version+1,targets:[{...scope,params}]};
  assert.equal(await api(product,'grants/issue',incorrect),null);
  await assert.rejects(api(artist,'grants/issue',incorrect),stale);
  const issued=await api(artist,'grants/issue',{...command,targets:[{...scope,params}]});
  const [grant]=issued.grants;
  const id=grant.grant_id;
  assert.equal(grant.available,true);
  assert.deepEqual(grant.params,params);
  assert.equal(grant.object_id,read.object_id);
  assert.equal(grant.operation,read.operation);
  assert.equal(grant.installation_id,installation);
  assert.equal(grant.history[0].outcome,'issued');
  assert.equal((await api(owner,'grants/get',{id})).params,null);
  assert.equal(await api(product,'grants/get',{id}),null);
  assert.deepEqual(await api(product,'grants'),[]);
  assert.equal(await api(product,'grants/revoke',{id,expected_version:0}),null);
  assert(!('params' in (await api(artist,'grants'))[0]));
  const message={action:'reserve',...scope,params,executor_id,version,request_id:randomUUID(),
    grant_id:id,generation:grant.generation};
  const decision=await a.send({action:'machine',proof:signer.sign(message)});
  const detail=await api(artist,'grants/get',{id});
  assert.equal(detail.decisions[0].decision_id,decision.decision_id);
  assert.equal(detail.decisions[0].outcome,'unknown');
  assert.equal(detail.history.at(-1).outcome,'reserved');
  await assert.rejects(api(artist,'grants/revoke',{id,expected_version:0}),stale);
  const revoked=await api(artist,'grants/revoke',{id,expected_version:grant.generation});
  assert.equal(revoked.revoked,true);
  assert.equal(revoked.available,false);
  assert.equal(revoked.history.at(-1).outcome,'revoked');
  console.log(JSON.stringify({apiGrants:'ok',target:'exact',history:true,decision:true,revoked:true}));
});
