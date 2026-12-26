import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { withAccounts } from './account-lab.mjs';
import { enroll } from './external-setup.mjs';
import { peer } from './mtls.mjs';
import { createSigner } from '../examples/adapter/proof.mjs';

await withAccounts(async lab => {
  const {db} = lab;
  const owner = await enroll(lab,null,'owner');
  const user = await enroll(lab,owner,'operator');
  const next = await enroll(lab,owner,'successor');
  const installation = 'lode-a';
  const adapter = peer(lab,'a');
  const stranger = peer(lab,'b');
  const register = await owner.client.post('adapter',{action:'register',installation,product:'lode',
    fingerprint:adapter.fingerprint,owner:owner.id,contract_version:1,capability_version:1,adapter_version:'1.0'});
  assert.equal(register.status,200);

  const sql = (text,...args) => db.migrator.query(text,args);
  const admin = async (operator,action,params,status=200) => {
    const response = await operator.client.post('machine',{action,...params});
    assert.equal(response.status,status,operator.login+' / '+action);
    return response.body;
  };
  const submit = (operator,kind,id,signer,status=200) =>
    admin(operator,'register',{kind,owner:id,public_key:signer.public_key},status);
  const ref = ({executor_id,version}) => ({executor_id,version});
  const proof = (signer,registration,fields={}) => ({action:'machine',schema_version:1,
    proof:signer.sign({action:'prove-key',installation,...ref(registration),
      challenge:registration.challenge,...fields})});
  const send = async (packet,status=200,remote=adapter) => {
    const response = await remote.post(installation,packet);
    assert.equal(response.status,status,'key possession');
    return response.body;
  };
  const read = async item => (await sql(`SELECT e.*,p.kind AS principal_kind,p.owner_id AS principal_owner,
      p.status,psina.live_epoch(p.id) AS browser_epoch FROM psina.executors e
      JOIN psina.principals p ON p.id=e.executor_id WHERE e.executor_id=$1`,item.executor_id)).rows[0];
  const reviews = async item => (await sql(`SELECT owner_id,reason,reviewed_by FROM psina.executor_reviews
    WHERE executor_id=$1 ORDER BY requested_at,id`,item.executor_id)).rows;
  for (const statement of ['SELECT * FROM psina.executors','SELECT * FROM psina.executor_keys',
    'DELETE FROM psina.executor_reviews',"SELECT psina.executor_admin('id','{}')",
    "SELECT psina.executor_prove('{}')"]) {
    await assert.rejects(db.app.query(statement),{code:'42501'});
  }

  const key = createSigner(), other = createSigner();
  for (const type of ['human','service','builder','installer']) {
    await submit(user,type,user.id,key,403);
  }
  await submit(user,'agent',next.id,key,403);
  await admin(user,'register',{kind:'agent',owner:user.id,public_key:'invalid'},403);
  await admin(user,'register',{kind:'agent',owner:user.id,public_key:key.public_key,actor:owner.id},403);
  const agent = await submit(user,'agent',user.id,key);
  assert(agent.ok && agent.version===1 && agent.challenge && agent.executor_id!==user.id);
  const pending = await read(agent);
  assert.equal(pending.active,false);
  assert.equal(pending.status,'pending');
  assert.equal(pending.kind,'agent');
  assert.equal(pending.browser_epoch,null);
  await submit(owner,'service',agent.executor_id,other,403);
  await submit(next,'agent',next.id,key,403);
  await admin(next,'disable',ref(agent),403);
  await admin(owner,'transfer',{...ref(agent),owner:next.id},403);
  await admin(user,'prove-key',{...ref(agent),challenge:agent.challenge,public_key:key.public_key},403);
  const packet = proof(key,agent);
  await send(packet,403,stranger);
  await send(proof(other,agent),403);
  await send(proof(key,agent,{executor_id:user.id}),403);
  await send(proof(key,agent,{challenge:randomUUID()}),403);
  await send(proof(key,agent,{installation:'lode-b'}),403);
  await send(proof(key,agent,{version:2}),403);
  await send(proof(key,agent,{kind:'service'}),403);
  assert.equal((await read(agent)).active,false);
  const attempts = await Promise.all([adapter.post(installation,packet),adapter.post(installation,packet)]);
  assert.deepEqual(attempts.map(r=>r.status).sort(),[200,403]);
  await send(packet,403);
  assert.equal((await read(agent)).active,true);

  await admin(next,'rotate',{...ref(agent),public_key:other.public_key},403);
  const rotation = await admin(user,'rotate',{...ref(agent),public_key:other.public_key});
  assert.equal(rotation.version,2);
  assert.equal(rotation.executor_id,agent.executor_id);
  assert.notEqual(rotation.challenge,agent.challenge);
  assert.equal((await read(agent)).active,false);
  await send(packet,403);
  await send(proof(key,rotation),403);
  await send(proof(other,rotation));
  await submit(owner,'service',owner.id,key,403);
  await admin(user,'rotate',{...ref(rotation),public_key:key.public_key},403);
  assert.equal((await read(rotation)).active,true);
  await admin(user,'disable',ref(agent),403);
  const disabled = await admin(user,'disable',ref(rotation));
  assert.equal(disabled.version,3);
  assert.equal((await read(agent)).status,'disabled');
  await send(proof(other,rotation),403);
  await admin(user,'rotate',{...ref(disabled),public_key:createSigner().public_key},403);
  await submit(next,'agent',next.id,other,403);
  assert.equal((await sql(`SELECT * FROM psina.executor_keys
    WHERE executor_id=$1 AND revoked_at IS NOT NULL`,agent.executor_id)).rowCount,2);

  const expiredKey = createSigner();
  const expired = await submit(user,'agent',user.id,expiredKey);
  await sql('UPDATE psina.executors SET challenge_expires_at=clock_timestamp() WHERE executor_id=$1',
    expired.executor_id);
  await send(proof(expiredKey,expired),403);
  const machines = {};
  for (const kind of ['service','builder','installer']) {
    const signer = createSigner();
    const item = await submit(owner,kind,user.id,signer);
    await send(proof(signer,item));
    const state = await read(item);
    assert.equal(state.kind,kind);
    assert.equal(state.principal_kind,'service');
    assert.equal(state.browser_epoch,null);
    assert.equal(state.owner_id,user.id);
    assert.equal(state.review_required,false);
    await admin(user,'disable',ref(item),403);
    machines[kind] = item;
  }
  const {service,builder,installer} = machines;
  await admin(owner,'transfer',{...ref(installer),owner:next.id},403);
  await admin(user,'transfer',{...ref(service),owner:next.id},403);
  await admin(owner,'transfer',{...ref(service),owner:builder.executor_id},403);
  const before = await read(service);
  await admin(owner,'transfer',{...ref(service),owner:next.id});
  const changed = await read(service);
  assert.equal(changed.owner_id,next.id);
  assert.equal(changed.principal_owner,next.id);
  assert.equal(changed.active,true);
  assert.equal(changed.version,before.version);
  assert.equal(changed.public_key,before.public_key);
  assert.equal(changed.review_required,true);
  assert.deepEqual(await reviews(service),[{owner_id:next.id,reason:'owner_changed',reviewed_by:null}]);
  await admin(next,'review',ref(service),403);
  await admin(owner,'review',ref(service));
  assert.equal((await read(service)).review_required,false);
  assert.equal((await reviews(service))[0].reviewed_by,owner.id);

  await sql("UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1",user.id);
  const flagged = await read(builder);
  assert.equal(flagged.review_required,true);
  assert.equal(flagged.active,true);
  assert.equal(flagged.owner_id,user.id);
  assert.equal((await read(service)).review_required,false);
  assert.deepEqual(await reviews(builder),[{owner_id:user.id,reason:'owner_inactive',reviewed_by:null}]);
  await admin(owner,'review',ref(builder),403);
  await sql("UPDATE psina.principals SET status='active',version=version+1 WHERE id=$1",user.id);
  assert.equal((await read(builder)).review_required,true);
  await admin(owner,'review',ref(builder));
  assert.equal((await read(builder)).review_required,false);
  await sql("UPDATE psina.executors SET reviewed_at=clock_timestamp()-interval '30 days' WHERE executor_id=$1",
    service.executor_id);
  await admin(owner,'review',ref(service));
  assert.equal((await reviews(service)).at(-1).reason,'periodic');
  assert.equal((await sql(`SELECT * FROM psina.executors
    WHERE executor_id=$1 AND reviewed_at>clock_timestamp()-interval '30 days'`,service.executor_id)).rowCount,1);
  assert.equal((await sql(`SELECT * FROM psina.auth_events WHERE action='executor.prove-key'
    AND actor_id=target_id`)).rowCount,5);
  await sql("UPDATE psina.sessions SET mfa=clock_timestamp()-interval '5 minutes' WHERE principal_id=$1",owner.id);
  await admin(owner,'review',ref(service),403);
  assert.ok(!lab.logs().includes(agent.challenge));
  console.log(JSON.stringify({executors:'ok',kinds:4,oneTimeProof:true,revokedKeys:2,
    ownerChanged:'reviewed',blockedContact:'reviewed',keyVersionStable:true}));
},{adapters:true});
