import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {bridge} from '../adapters/smelter/bridge.mjs';
import {createSigner} from '../examples/adapter/proof.mjs';
import {withProduct} from './product-lab.mjs';
import {assertFenced,hash,launch,seed} from './smelter-store.mjs';

const installation='smelter',project='tide';
const channel=object_id=>({object_type:'channel',object_id,operation:'channel.package'});
const scope=operation=>({object_type:'project',object_id:project,operation});
const qa=channel('qa'),release=channel('release-candidate');
const [read,log,start,cancel,retry,publish]=['runs.read','logs.read','build.start',
  'build.cancel','build.retry','build.publish'].map(scope);
const targets=[qa,release,read,log,start,cancel,retry,publish];
const denied=p=>assert.rejects(p,{code:'denied'});
const shared=['admin','reader','operator','publisher'];
const code=()=>randomBytes(32).toString('hex');
const selection=({run,attempt})=>({run,attempt});
const file=(entry,channel='qa')=>({channel,event:entry.event,sha256:entry.sha256,...selection(entry)});

await withProduct(async ({lab,db,owner,artists,connect})=>{
  const store=seed(db.root);
  const old=shared.map(store.token);
  let host=launch(store.root),lose=false,deliveries=0;
  try {
    async function call(body) {
      const result=await host.call(body);
      if(body.op==='start' && body.kind==='service') {
        deliveries++;
        if(lose) {lose=false;throw Error('Response lost after commit');}
      }
      return result;
    }
    const a=code(),b=code();
    const accounts=new Map([
      ['art',{project,digest:hash(a),channels:['qa'],rights:[qa.operation,read.operation,log.operation]}],
      ['ops',{project,digest:hash(b),channels:['qa','release-candidate'],rights:targets.map(t=>t.operation)}]
    ]);
    const adapter=bridge({call,installation,accounts});
    for(const [i,token] of old.entries()) {
      assert.equal((await call({op:'shared',token})).role,shared[i]);
      assert.throws(()=>adapter.identify(token),{code:'denied'});
    }
    const site=await connect({installation,kind:'smelter',local_id:'art',local_project:project,adapter,
      targets,prove:()=>adapter.identify(a),additional:[{name:'b',local_id:'ops',prove:()=>adapter.identify(b)}]});
    assert.throws(()=>adapter.identify(a),{code:'denied'});
    const sign=async(who=artists.a)=>adapter.signIn(site,await site.login(who));
    await site.setMode('pilot');
    for(const token of old) await denied(call({op:'shared',token}));
    assert.equal(store.schema(),10);
    await host.close();
    host=null;
    assertFenced(store.root);
    host=launch(store.root);
    await denied(call({op:'shared',token:old[0]}));
    await site.setMode('managed');
    for(const token of old) await denied(call({op:'shared',token}));
    store.checkHistory();
    const native=await call({op:'register-worker'});
    await denied(call({op:'shared',token:native.token}));
    assert.throws(()=>adapter.identify(native.token),{code:'denied'});

    const head={channel:'qa'};
    await denied((await sign()).run('head',head));
    await site.grant(qa);
    const art=await sign();
    const first=await art.run('head',head);
    const packet=await art.run('package',{...file(first),offset:0});
    assert.equal(hash(Buffer.from(packet.hex,'hex')),first.sha256);
    await denied(art.run('runs',{limit:1,offset:0}));
    await denied(art.run('head',{channel:'release-candidate'}));
    await denied(art.run('log',{...selection(first),offset:0}));
    await denied(art.run('start',{request_id:randomUUID()}));
    await denied(art.run('retry',{pipeline:randomUUID(),request_id:randomUUID()}));
    await denied(art.run('cancel',selection(first)));
    await site.grant([read,log]);
    const reviewer=await sign();
    await denied(art.run('runs',{limit:1,offset:0})); // no ambient expansion
    const entries=[];
    for(const offset of [0,1,2]) {
      const page=await reviewer.run('runs',{limit:1,offset});
      assert.equal(page.total,2);
      assert.equal(page.items.length,offset===2?0:1);
      entries.push(...page.items);
    }
    const all=store.select('SELECT project,run_id AS run,attempt_id AS attempt,pipeline_id AS pipeline FROM runs JOIN pipelines USING(pipeline_id)');
    assert.deepEqual(entries.map(r=>r.run).sort(),all.filter(r=>r.project===project).map(r=>r.run).sort());
    assert.equal((await reviewer.run('report',selection(first))).verdict,'passed');
    assert.equal((await reviewer.run('diagnostics',selection(first))).exit_code,0);
    const hidden=all.filter(r=>r.project!==project);
    assert.deepEqual(hidden.map(r=>r.project).sort(),['other','unregistered']);
    for(const r of hidden) {
      await denied(reviewer.run('report',selection(r)));
      await denied(reviewer.run('diagnostics',selection(r)));
      await denied(reviewer.run('log',{...selection(r),offset:0}));
      await denied(reviewer.run('package',{...file(first),...selection(r),offset:0}));
      await denied(reviewer.run('runs',{project:r.project,limit:10,offset:0}));
      await denied(call({project:r.project,op:'runs',installation,kind:'human',local_id:'art',
        actor:artists.a.id,deadline:Date.now()+4500,limit:10,offset:0}) );
    }
    const stream=reviewer.stream('log',selection(first));
    const chunk=await stream.next();
    assert.ok(!chunk.done && chunk.value.length===8192);
    const began=performance.now();
    await site.revoke(log);
    await denied(stream.next());
    const stopMs=Math.ceil(performance.now()-began);
    assert.ok(stopMs<=5000);
    await site.grant(log);
    await denied(reviewer.run('log',{...selection(first),offset:0}));

    await site.grant([start,read,release],artists.b);
    const operator=await sign(artists.b);
    const initial={request_id:randomUUID()};
    const started=await operator.run('start',initial);
    assert.deepEqual(await operator.run('start',initial),started);
    const cancelRun={run:started.run,attempt:null};
    const repeat={pipeline:started.pipeline,request_id:randomUUID()};
    await denied(operator.run('cancel',cancelRun));
    await denied(operator.run('retry',repeat));
    const candidate=await operator.run('head',{channel:'release-candidate'});
    const decision={channel:'qa',...selection(candidate),sha256:candidate.sha256,
      expected_id:first.event,request_id:randomUUID(),confirm:true};
    await denied(operator.run('publish',decision));
    await denied(art.run('publish',decision));
    await site.grant([cancel,retry,publish],artists.b);
    const publisher=await sign(artists.b);
    assert.equal((await publisher.run('cancel',cancelRun)).status,'cancelled');
    const retried=await publisher.run('retry',repeat);
    assert.notEqual(retried.pipeline,started.pipeline);
    assert.deepEqual(await publisher.run('retry',repeat),retried);
    for(const item of hidden) {
      await denied(publisher.run('retry',{pipeline:item.pipeline,request_id:randomUUID()}));
      await denied(publisher.run('cancel',selection(item)));
      await denied(publisher.run('publish',{...decision,...selection(item)}));
    }
    await denied(publisher.run('publish',{...decision,confirm:false}));
    await denied(publisher.run('publish',{...decision,attempt:first.attempt}));
    const moved=await publisher.run('publish',decision);
    assert.deepEqual(await publisher.run('publish',decision),moved);
    await denied(art.run('package',{...file(first),offset:0}));
    const current=await art.run('head',head);
    assert.equal(current.event,moved.event);
    assert.equal(current.attempt,candidate.attempt);
    await denied(art.run('package',{...file(candidate),offset:0}));
    assert.equal(store.select('SELECT actor FROM channel_events WHERE id=?',moved.event)[0].actor,
      'psina:human:'+artists.b.id);

    async function register(kind,who,operations) {
      async function cmd(action,fields,status=200) {
        const response=await who.client.post('machine',{action,...fields});
        assert.equal(response.status,status,kind+' / '+action);
        return response.body;
      }
      const signer=createSigner();
      const {executor_id,version,challenge}=await cmd('register',{kind,owner:who.id,public_key:signer.public_key});
      const ref={executor_id,version};
      const proof=signer.sign({...ref,challenge,installation,action:'prove-key'});
      assert.equal((await site.send({action:'machine',proof})).ok,true);
      assert.notEqual(executor_id,native.agent_id);
      adapter.assign(executor_id,{kind,owner:who.id,operations,project,channel:'qa'});
      async function grant(target,params,expected=200) {
        const scope={...target,installation,project_id:site.project,params};
        const issued=await cmd('issue',{...ref,confirm:true,idempotency_key:randomUUID(),
          targets:[{...scope,seconds:900,max_uses:1}]},expected);
        if(expected!==200) return;
        const {grant_id,generation}=issued.grants[0];
        const request_id=randomUUID();
        const sign=action=>signer.sign({...scope,...ref,request_id,grant_id,generation,action});
        return {request_id,proof:sign('reserve'),continuation:sign('continue'),
          status:()=>cmd('status',{grant_id}),revoke:()=>cmd('revoke',{grant_id,generation})};
      }
      return {executor_id,grant};
    }
    const builder=await register('builder',owner,['channel.package']);
    const service=await register('service',owner,['build.start','runs.read']);
    const agent=await register('agent',artists.a,['runs.read']);
    await builder.grant(publish,{},403);
    await builder.grant(start,{},403);
    await service.grant(qa,{},403);
    await service.grant(publish,{},403);
    await agent.grant(qa,{},403);
    const pack=await builder.grant(qa,{...file(current),offset:0});
    const result=await adapter.machine(site,pack);
    assert.equal(hash(Buffer.from(result.result.hex,'hex')),current.sha256);
    assert.equal((await pack.status()).decisions[0].outcome,'completed');
    const page={limit:1,offset:0};
    for(const identity of [agent,service]) {
      const job=await identity.grant(read,page);
      const visible=await adapter.machine(site,job);
      assert.equal(visible.result.total,4);
      assert.equal(visible.result.items.length,1);
    }
    const interrupted=await service.grant(start,{});
    await denied(adapter.machine(site,{...interrupted,prepare:interrupted.revoke}));
    const cancelled=await interrupted.status();
    assert.ok(cancelled.revoked && cancelled.decisions[0].outcome==='cancelled');
    const queued=await service.grant(start,{});
    lose=true;
    const final=await adapter.machine(site,queued);
    assert.equal(deliveries,2);
    assert.equal(final.receipt_id,final.result.pipeline);
    assert.equal((await queued.status()).decisions[0].receipt_id,final.receipt_id);
    await denied(adapter.machine(site,queued));
    const jobs=store.select('SELECT * FROM psina_jobs');
    assert.equal(jobs.length,3);
    assert.equal(jobs.filter(j=>j.request_id===queued.request_id && j.actor==='psina:service:'+service.executor_id &&
      j.pipeline_id===final.receipt_id).length,1);
    assert.equal(store.select("SELECT count(*) n FROM pipelines WHERE project='tide'")[0].n,5);
    assert.equal(store.select("SELECT count(*) n FROM pipelines WHERE project<>'tide'")[0].n,2);
    store.checkHistory();
    if(process.env.PSINA_MAINTENANCE==='1') {
      const {exerciseMaintenance}=await import('./maintenance.mjs');
      await exerciseMaintenance({lab,owner,site});
    }
    await site.setMode('standalone');
    assert.equal(store.schema(),9);
    await denied(art.run('head',head));
    for(const [i,token] of old.entries()) {
      await denied(call({op:'shared',token}));
      assert.equal((await call({op:'shared',token:store.token(shared[i])})).role,shared[i]);
    }
    store.checkHistory();
    const evidence={A14:true,platform:process.platform,smelter:'1.2.2',
      source:process.env.SMELTER_SOURCE,tree:process.env.SMELTER_TREE,sha256:store.sha256,
      T141:{installation,project,roles:[...accounts].map(([id,{rights,channels}])=>({id,rights,channels})),
        links:[...site.links.values()].map(l=>l.link_id),history:store.baseline,isolatedSharedKeys:4},
      T142:{total:entries.length,hidden:hidden.length,pages:[1,1,0],streamStopMs:stopMs},
      T143:{qa:first.event,changed:current.event,attempt:current.attempt,publisher:artists.b.id,
        release:candidate.event,staleLinkDenied:true,started:started.pipeline,retried:retried.pipeline},
      T144:{worker:native.agent_id,builder:builder.executor_id,agent:agent.executor_id,
        service:service.executor_id,submission:final.receipt_id,deliveries,launches:1,rollback:true}};
    writeFileSync(join(process.env.RUNNER_TEMP??db.root,'smelter.json'),JSON.stringify(evidence,null,2)+'\n');
    console.log(JSON.stringify(evidence));
  } finally {await host?.close();}
});
