// A07. The lab role simulates deadlines, provider policy and account
// suspension. Grants, reservations and results cross HTTPS or mTLS.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {join} from 'node:path';
import {access} from './access-lab.mjs';
import {withAdapters} from './adapter-lab.mjs';
import {createSigner} from '../examples/adapter/proof.mjs';
import {MachineAdapter} from '../examples/adapter/machine.mjs';

await withAdapters(async ({db,owner,artist,product,subject,project,read,write,matrix,request,a,b,c}) => {
  const sql = (text,...args) => db.migrator.query(text,args);
  const admin = async (actor,action,fields,expected=200) => {
    const r = await actor.client.post('machine',{action,...fields});
    assert.equal(r.status,expected,action);
    return r.body;
  };
  const make = async (kind,actor,contact) => {
    const key = createSigner();
    const {executor_id,version,challenge} = await admin(actor,'register',
      {kind,owner:contact.id,public_key:key.public_key});
    const ref = {executor_id,version};
    const proof = key.sign({action:'prove-key',installation:a.installation,...ref,challenge});
    assert.equal((await a.send({action:'machine',proof})).ok,true);
    return {key,ref,actor};
  };
  const issue = (machine,targets,fields={},expected=200) => admin(machine.actor,'issue',
    {...machine.ref,targets,idempotency_key:randomUUID(),confirm:true,...fields},expected);
  const status = (g,actor=owner) => admin(actor,'status',{grant_id:g.grant_id});
  const revoke = (g,actor=owner) => admin(actor,'revoke',{grant_id:g.grant_id,generation:g.generation});
  const payload = (m,g,changes={}) => {
    const {expires_at,max_uses,revoked,...scope} = g;
    return {action:'reserve',...scope,...m.ref,request_id:randomUUID(),...changes};
  };
  const sync = async s => {
    await s.client.sync();
    await s.client.sync();
    assert.equal((await s.status()).waiting,false);
  };
  const restore = async suffix => {
    await request('reports'+suffix,read,[b]);
    await request('edits'+suffix,write,[a]);
    await Promise.all([sync(a),sync(b)]);
    assert.equal((await matrix()).rights.length,2);
  };
  function client(sim) {
    return new MachineAdapter({file:join(db.root,sim.installation+'-machine.sqlite'),
      installation:sim.installation,authorize:()=>sim.localPermission,current:()=>sim.valid!==false,
      post:async body=>{
        if (sim.hold && body.action==='machine-result') {
          sim.held = body;
          throw new Error('receipt unavailable');
        }
        return sim.send(body);
      }});
  }
  const ca = client(a), cb = client(b), cc = client(c);
  const target = (sim,operation) => ({installation:sim.installation,project_id:project,...operation,params:{revision:7}});
  const inspect = target(b,read), edit = target(a,write), own = target(a,read);
  try {
    await restore('first');
    const agent = await make('agent',artist,artist);
    const service = await make('service',owner,artist);
    const builder = await make('builder',owner,artist);
    const installer = await make('installer',owner,artist);
    const pair = [inspect,edit];
    const consent = {idempotency_key:randomUUID()};
    for (const statement of ['SELECT * FROM psina.machine_grants','SELECT * FROM psina.machine_decisions',
      'SELECT * FROM psina.machine_audit',"SELECT psina.machine_use('lode-a','{}')"]) {
      await assert.rejects(db.app.query(statement),{code:'42501'});
    }
    await issue(agent,pair,{confirm:false},403);
    await issue(agent,[inspect,own],{},403);
    await issue(agent,[{...edit,seconds:28801}],{},403);
    await issue(agent,[{...edit,operation:'task.approve'}],{},403);
    await issue(agent,[{...edit,operation:'policy.update'}],{},403);
    await issue(agent,[edit],{delegate:service.ref.executor_id},403);
    await issue({...agent,actor:owner},pair,{},403);
    await issue(builder,[own],{},403);
    await issue(installer,[own],{},403);
    assert.equal((await sql('SELECT * FROM psina.machine_jobs')).rowCount,0);
    const job = await issue(agent,pair,consent);
    assert.deepEqual(await issue(agent,pair,consent),job);
    await issue(agent,[edit],consent,403);
    const [first,second] = job.grants;
    assert.equal(job.grants.length,2);
    assert.notEqual(first.grant_id,second.grant_id);
    assert.equal(first.max_uses,1);
    assert.equal(Date.parse(first.expires_at)-Date.parse(job.issued_at),900000);
    const one = payload(agent,first), two = payload(agent,second);
    await assert.rejects(b.send({action:'machine',proof:service.key.sign(one)}),{status:403});
    await assert.rejects(a.send({action:'machine',proof:agent.key.sign(one)}),{status:403});
    for (const change of [{object_id:'other'},{params:{revision:8}},{project_id:'north'},
      {operation:'task.approve'},{generation:first.generation+1}]) {
      await assert.rejects(cb.execute(agent.key.sign({...one,...change})));
    }
    assert.equal((await status(first)).uses,0);
    const race = await Promise.allSettled([one,payload(agent,first)].map(p=>cb.execute(agent.key.sign(p))));
    assert.equal(race.filter(r=>r.status==='fulfilled').length,1);
    const done = race.find(r=>r.status==='fulfilled').value;
    assert.equal(done.outcome,'completed');
    assert.ok(done.reported && !done.late && cb.effect(done.request_id));
    assert.equal((await status(first)).uses,1);
    assert.equal((await status(second)).job_id,done.job_id);
    const retry = {...one,request_id:done.request_id};
    assert.deepEqual(await cb.execute(agent.key.sign(retry)),done);
    await assert.rejects(cb.execute(agent.key.sign({...retry,params:{revision:9}})));
    assert.equal((await status(first)).decisions.length,1);
    assert.equal((await b.send({action:'machine',proof:agent.key.sign(retry)})).ok,false);
    console.log(JSON.stringify({A07:'issued',job:job.job_id,read:first.grant_id,write:second.grant_id,
      decision:done.decision_id,receipt:done.receipt_id,race:'one effect'}));
    // Hold a real receipt across withdrawal. Completion is not rolled back.
    const extra = await issue(agent,[inspect,edit]);
    b.hold = true;
    const delayed = payload(agent,extra.grants[0]);
    const saved = await cb.execute(agent.key.sign(delayed));
    assert.equal(saved.reported,false);
    assert.ok(cb.effect(delayed.request_id));
    assert.equal((await status(extra.grants[0])).decisions[0].outcome,'unknown');

    const long = payload(agent,extra.grants[1]);
    let portions = 0, t0;
    const cancelled = await ca.execute(agent.key.sign(long),{
      portions:2,continueProof:agent.key.sign({...long,action:'continue'}),
      prepare:async index=>{
        portions++;
        assert.equal(index,0);
        t0 = performance.now();
        assert.equal((await access(owner,'exclude',{project,subject})).ok,true);
      }
    });
    const stoppedMs = Math.ceil(performance.now()-t0);
    assert.ok(stoppedMs<=5000 && portions===1);
    assert.equal(cancelled.outcome,'cancelled');
    assert.ok(cancelled.reported);
    assert.equal(ca.effect(long.request_id),null);
    assert.equal((await matrix()).rights.length,0);
    assert.equal((await status(first)).decisions[0].outcome,'completed');
    const withdrawn = await status(second);
    assert.ok(withdrawn.revoked && withdrawn.generation>second.generation && !withdrawn.available);
    await assert.rejects(ca.execute(agent.key.sign(two)));
    b.hold = false;
    const late = await cb.retry(delayed.request_id);
    assert.ok(late.reported && late.late && late.outcome==='completed');
    assert.deepEqual(await b.send(b.held),{ok:true,late:true});
    await assert.rejects(b.send({...b.held,outcome:'cancelled'}),{status:403});
    await assert.rejects(a.send(b.held),{status:403});
    await Promise.all([sync(a),sync(b)]);
    await restore('new');
    assert.equal(await a.client.check({...a.input,...write}),true);
    await assert.rejects(ca.execute(agent.key.sign(two)));
    assert.equal(ca.effect(two.request_id),null);
    assert.equal((await status(second)).uses,0);
    console.log(JSON.stringify({A07:'withdrawn',stoppedMs,portions,old:second.generation,
      next:withdrawn.generation,restored:true,staleEffects:0,late:late.decision_id,cancelled:cancelled.decision_id}));

    const local = (await issue(agent,[{...edit,max_uses:2}])).grants[0];
    for (const flag of ['localPermission','valid']) {
      a[flag] = false;
      const p = payload(agent,local);
      assert.equal((await ca.execute(agent.key.sign(p))).outcome,'cancelled');
      assert.equal(ca.effect(p.request_id),null);
      a[flag] = true;
    }
    const explicit = (await issue(agent,[edit])).grants[0];
    await admin(product,'status',{grant_id:explicit.grant_id},403);
    assert.ok((await revoke(explicit,artist)).revoked);
    await assert.rejects(ca.execute(agent.key.sign(payload(agent,explicit))));
    const expiring = (await issue(agent,[edit])).grants[0];
    await sql('UPDATE psina.machine_grants SET expires_at=clock_timestamp() WHERE grant_id=$1',expiring.grant_id);
    await assert.rejects(ca.execute(agent.key.sign(payload(agent,expiring))));
    const another = await make('agent',artist,artist);
    const stale = (await issue(another,[edit])).grants[0];
    await admin(artist,'disable',another.ref);
    assert.ok((await status(stale)).revoked);
    await assert.rejects(ca.execute(another.key.sign(payload(another,stale))));

    // Model an already authenticated external session close to its eight-hour limit.
    await sql(`INSERT INTO psina.external_sources(id,issuer,fingerprint,status,tested)
      VALUES('provider','https://id.example.test',sha256('fixture'::bytea),'enabled',true)`);
    await sql(`INSERT INTO psina.identities(id,studio_id,principal_id,issuer,subject,status)
      VALUES('test-id','tide',$1,'https://id.example.test','user','active')`,subject);
    await sql(`UPDATE psina.sessions SET external_source='provider',external_mfa=true,
      external_auth=clock_timestamp()-interval '8 hours'+interval '120 seconds' WHERE principal_id=$1`,subject);
    await issue(agent,[edit],{},403); // Studio still permits only local authentication.
    await sql("UPDATE psina.login_rules SET methods=ARRAY['local','provider'] WHERE scope='*'");
    const external = await issue(agent,[{...edit,seconds:28800}]);
    assert.ok(Date.parse(external.grants[0].expires_at)-Date.parse(external.issued_at)<=120001);
    const signed = agent.key.sign(payload(agent,external.grants[0]));
    assert.equal((await status(external.grants[0])).available,true);
    await sql("UPDATE psina.external_sources SET status='disabled' WHERE id='provider'");
    await sql('SELECT psina.prune_logins()');
    assert.ok((await status(external.grants[0])).revoked);
    await Promise.all([sync(a),sync(b)]);
    await assert.rejects(ca.execute(signed));

    // Smelter QA packaging belongs to a separately enrolled build machine.
    const pack = target(c,{operation:'channel.package',object_type:'channel',object_id:'qa'});
    await sync(c);
    await issue(service,[pack],{},403);
    await issue(installer,[pack],{},403);
    await issue(agent,[pack],{},403);
    const build = (await issue(builder,[pack])).grants[0];
    const buildOp = payload(builder,build);
    await assert.rejects(cc.execute(installer.key.sign({...buildOp,...installer.ref})));
    await assert.rejects(cc.execute(builder.key.sign({...buildOp,object_id:'release'})));
    const built = await cc.execute(builder.key.sign(buildOp));
    assert.ok(built.kind==='builder' && built.reported && built.outcome==='completed');
    assert.equal(cc.effect(buildOp.request_id).object_id,'qa');

    // The service can read a path the contact cannot, but cannot inherit the
    // contact's path.write permission or use a builder/installer credential.
    await issue(service,[{...own,seconds:2592001}],{},403);
    await sql("UPDATE psina.executors SET reviewed_at=clock_timestamp()-interval '30 days' WHERE executor_id=$1",
      service.ref.executor_id);
    await issue(service,[own],{},403);
    await admin(owner,'review',service.ref);
    const serviceGrant = (await issue(service,[{...own,max_uses:3,seconds:2592000}])).grants[0];
    assert.deepEqual((await sql(`SELECT session_id,parent_id FROM psina.machine_grants WHERE grant_id=$1`,
      serviceGrant.grant_id)).rows,[{session_id:null,parent_id:null}]);
    const op = changes=>payload(service,serviceGrant,changes);
    await assert.rejects(ca.execute(service.key.sign(op({operation:'path.write'}))));
    for (const wrong of [agent,builder,installer]) {
      await assert.rejects(ca.execute(wrong.key.sign(op(wrong.ref))));
    }
    const runService = async () => {
      const result = await ca.execute(service.key.sign(op()));
      assert.ok(result.reported && result.outcome==='completed');
      assert.equal(result.kind,'service');
      assert.equal(result.owner_id,artist.id);
      return result.decision_id;
    };
    const before = await runService();
    await admin(owner,'transfer',{...service.ref,owner:product.id});
    await issue(service,[edit],{},403);
    await issue(service,[own],{},403);
    await issue({...service,actor:product},[own],{},403);
    const after = await runService();
    await admin(owner,'review',service.ref);
    const renewed = (await issue(service,[own])).grants[0];
    assert.ok((await revoke(renewed)).revoked);
    await sql("UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1",product.id);
    await issue(service,[own],{},403);
    await admin(owner,'review',service.ref,403);
    const blocked = await runService();
    assert.equal((await status(serviceGrant)).expires_at,serviceGrant.expires_at);
    await assert.rejects(ca.execute(service.key.sign(op())));
    const reviews = (await sql(`SELECT reason,reviewed_at IS NOT NULL AS reviewed FROM psina.executor_reviews
      WHERE executor_id=$1 ORDER BY requested_at`,service.ref.executor_id)).rows;
    assert.deepEqual(reviews,[{reason:'periodic',reviewed:true},{reason:'owner_changed',reviewed:true},
      {reason:'owner_inactive',reviewed:false}]);
    const audit = (await sql(`SELECT * FROM psina.machine_audit ORDER BY happened_at`)).rows;
    const has = (id,outcome) => audit.some(row=>row.decision_id===id && row.outcome===outcome);
    assert.ok(has(late.decision_id,'completed') && has(late.decision_id,'late_result'));
    assert.ok(has(cancelled.decision_id,'cancelled') && audit.some(row=>row.outcome==='denied'));
    assert.ok(audit.some(r=>r.kind==='agent' && r.owner_id===artist.id && r.executor_id===agent.ref.executor_id
      && r.job_id===job.job_id && r.decision_id===done.decision_id && r.outcome==='completed'));
    assert.ok(audit.some(r=>r.kind==='service' && r.owner_id===artist.id && r.issuer_id===owner.id &&
      r.executor_id===service.ref.executor_id && r.decision_id===blocked && r.outcome==='completed'));
    assert.ok(audit.every(row=>!('params' in row) && !('session_id' in row)));
    console.log(JSON.stringify({A07:'service',before,after,blocked,builder:built.decision_id,reviews,delegatedSession:false,
      providerRevoked:true,auditRows:audit.length}));
  } finally {
    ca.close();
    cb.close();
    cc.close();
  }
},{smelter:true});
