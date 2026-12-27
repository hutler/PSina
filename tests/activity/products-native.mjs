import assert from 'node:assert/strict';
import { randomBytes,randomUUID } from 'node:crypto';
import { mkdtempSync,readFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Client } from 'pg';
import { adapterProduct,installPostgres,installSQLite,postgresFeed,sqliteFeed } from '../../activity/products/index.mjs';
import { bridge as taskBridge } from '../../adapters/potask/bridge.mjs';
import { bridge as buildBridge } from '../../adapters/smelter/bridge.mjs';
import { bridge as reportBridge,scopes } from '../../adapters/shnir/bridge.mjs';
import { withProduct } from '../../scripts/product-lab.mjs';
import { directory,embed,seed } from '../../scripts/potask-store.mjs';
import { adjacent,target,seed as seedDepot } from '../../scripts/lode-depot.mjs';
import { bin,lodeServer } from '../../scripts/lode-server.mjs';
import { hash,launch,seed as seedBuild } from '../../scripts/smelter-store.mjs';
import { embed as reports,marker,seed as seedReport } from '../../scripts/shnir-lab.mjs';
import { channel,inspect } from './products-lab.mjs';

const secret=()=>randomBytes(32).toString('hex');
function writer(file){
  const db=new DatabaseSync(file);
  db.exec('PRAGMA busy_timeout=5000');
  return db;
}

export function potask(){
  return withProduct(async({db,connect})=>{
    const root=directory(db.root),f=await seed(root);
    return embed(root,false,async api=>{
      assert.equal((await api.local('','version')).schema,7);
      const installation='potask-sq',localProject=f.project;
      const native=writer(join(root,'potask.db'));
      try{
        const feed=installSQLite(native,channel('potask',installation),{localProject});
        // The source mutation and event both disappear on rollback.
        native.exec('BEGIN IMMEDIATE');
        native.prepare('UPDATE tasks SET revision=revision+1 WHERE id=?').run(f.task.id);
        assert.equal(native.prepare('SELECT count(*) n FROM activity_event').get().n,1);
        native.exec('ROLLBACK');
        assert.equal(native.prepare('SELECT seq FROM activity_stream').get().seq,0);
        const act=(token,op,body)=>api.local(token,op,{project_id:f.project,...body});
        const username='Activity manager';
        const invite=await act(f.token,'member.add',{username,role:'owner',team_id:f.team});
        const manager=await api.local('','auth.activate',{username,code:invite.code,password:secret()});
        const make=(team_id,assignee_id)=>act(manager.token,'task.create',{
          title:secret(),description:secret(),team_id,assignee_id});
        const allowed=await make(f.team,f.owner);
        const hidden=await make(f.qa,f.owner);
        const reassigned=await make(f.team,manager.user_id);
        const adapter=taskBridge({installation,call:api.bridge,team_id:f.team});
        const grant={object_type:'team',object_id:f.team,operation:'team.tasks'};
        const site=await connect({installation,kind:'potaskuha',local_id:f.owner,local_project:f.project,
          targets:[grant],adapter,prove:async()=>adapter.identify((await api.local('','auth.login',
            {username:f.username,password:f.password})).token),inventory:{authorship:[f.owner,f.agent]}});
        await site.setMode('pilot');
        await site.grant(grant);
        const service=adapterProduct({feed,site,adapter});
        await service.signIn(await site.login());
        return await inspect(root,native,feed,service,site.subject,async({sync,visible,denied,view})=>{
          const events=await sync();
          assert.equal(events.length,3);
          const event=await visible(events,{allow:allowed.id,hide:[hidden.id,reassigned.id]});
          assert.deepEqual(await view(event),{type:'task',revision:allowed.revision});
          await act(manager.token,'task.update',{task_id:allowed.id,expected_revision:allowed.revision,
            assignee_id:manager.user_id});
          await denied(event);
          const hide=[allowed.id,hidden.id,reassigned.id];
          await visible(await sync(),{allow:null,hide});
          const fresh=await make(f.team,f.owner);
          const next=await visible(await sync(),{allow:fresh.id,hide});
          await site.revoke(grant);
          await denied(next);
          await visible(await sync(),{allow:null,hide:[fresh.id,...hide]});
          return {sha256:api.sha256,rollback:true,hiddenTeam:true,assigneeChanged:true};
        });
      }finally{native.close();}
    });
  });
}

async function depot(context,name,test){
  const server=await lodeServer(context.db,name);
  const {installation,dir,adapter,local_id,prove}=server;
  const binding=channel('lode',installation);
  const objects=new Map([['rev2',target],['private2',adjacent]]);
  const options={localProject:target.depot,objects};
  let sqlite,pg;
  try{
    let feed;
    if(name==='a'){
      sqlite=writer(join(dir,'meta.db'));
      feed=installSQLite(sqlite,binding,options);
    }else{
      const url=new URL(readFileSync(join(dir,'test-postgres-url'),'utf8').trim());
      const schema=url.searchParams.get('options').split('=')[1];
      assert.match(schema,/^lode_t_[0-9_]+$/);
      pg=new Client({connectionString:url.href});
      await pg.connect();
      await installPostgres(pg,binding,{...options,schema});
      feed=await postgresFeed(pg,binding,options.localProject);
    }
    await seedDepot(server);
    const targets=[...objects.keys()].map(object_id=>({object_id,object_type:'revision',operation:'revision.read'}));
    const site=await context.connect({name,installation,local_id,prove,adapter,targets,local_project:target.depot,
      redirectUri:'https://127.0.0.1:'+(name==='a'?8441:8442)+'/callback'});
    site.loginTarget=targets[0];
    await site.setMode('pilot');
    await site.grant();
    const service=adapterProduct({feed,site,adapter,objects});
    await service.signIn(await site.login());
    return await inspect(dir,sqlite??pg,feed,service,site.subject,async({sync,visible,denied,view})=>{
      const events=await sync();
      assert.equal(events.length,2);
      const event=await visible(events,{allow:'rev2',hide:['private2']});
      assert.deepEqual(await view(event),{type:'revision',revision:2});
      await denied(events.find(e=>e!==event));
      await test({event,service,site,binding});
      await site.revoke(targets[0]);
      await denied(event);
      await visible(events,{allow:null,hide:['rev2','private2']});
      return {aclChecked:true};
    });
  }finally{sqlite?.close();await pg?.end();await server.close();}
}

export function lode(){
  return withProduct(async ctx=>{
    let pg;
    const sqlite=await depot(ctx,'a',async a=>{
      pg=await depot(ctx,'b',async b=>{
        assert.notEqual(a.event.object_id,b.event.object_id);
        for(const [to,from] of [[a,b],[b,a]]){
          const event={...from.event,installation_id:to.binding.installation};
          assert.equal(await to.service.view({binding:to.binding,person:to.site.subject,event}),null);
        }
      });
    });
    return {sha256:hash(readFileSync(bin('loded'))),sameRevisionIsolated:true,sqlite,pg};
  });
}

export function smelter(){
  return withProduct(async({db,connect,artists,project})=>{
    let store;
    process.env.ECOSYSTEM_PACKAGE='tide-one';
    try {store=seedBuild(db.root);} finally {delete process.env.ECOSYSTEM_PACKAGE;}
    const installation='smelter';
    // Smelter initializes its schema and WAL on startup. Finish the DDL
    // before spawn and wait for an actual reply before reopening SQLite.
    const file=join(store.root,'smelter.db'),binding=channel('smelter',installation);
    const admin=writer(file);
    try {installSQLite(admin,binding);} finally {admin.close();}
    const host=launch(store.root);
    let native;
    try{
      assert.equal((await host.call({op:'shared',token:store.token('reader')})).role,'reader');
      native=writer(file);
      const feed=sqliteFeed(native,binding);
      const a=secret(),b=secret();
      const qa={object_type:'channel',object_id:'qa',operation:'channel.package'};
      const release={...qa,object_id:'release-candidate'};
      const publish={object_type:'project',object_id:project,operation:'build.publish'};
      const adapter=buildBridge({installation,call:host.call,accounts:new Map([
        ['art',{project,digest:hash(a),channels:['qa'],rights:[qa.operation]}],
        ['ops',{project,digest:hash(b),channels:['qa','release-candidate'],rights:[release.operation,publish.operation]}]
      ])});
      const site=await connect({installation,kind:'smelter',local_id:'art',local_project:project,adapter,
        targets:[qa,release,publish],prove:()=>adapter.identify(a),
        additional:[{name:'b',local_id:'ops',prove:()=>adapter.identify(b)}]});
      await site.setMode('pilot');
      await site.setMode('managed');
      await site.grant(qa);
      await site.grant([release,publish],artists.b);
      const service=adapterProduct({feed,site,adapter});
      const login=await site.login();
      await service.signIn(login);
      const reader=await adapter.signIn(site,login);
      const ops=await adapter.signIn(site,await site.login(artists.b));
      const before=await reader.run('head',{channel:'qa'});
      const releaseHead=await ops.run('head',{channel:'release-candidate'});
      await assert.rejects(reader.run('start',{request_id:randomUUID()}),{code:'denied'});
      return await inspect(store.root,native,feed,service,site.subject,async({sync,visible,denied,view})=>{
        const events=await sync();
        assert.equal(events.length,2);
        const expected={allow:'qa',hide:['release-candidate']};
        const event=await visible(events,expected);
        assert.deepEqual(await view(event),{type:'build',size:before.size});
        const {attempt,run,sha256}=releaseHead;
        const moved=await ops.run('publish',{channel:'qa',attempt,run,sha256,
          expected_id:before.event,request_id:randomUUID(),confirm:true});
        assert.notEqual(moved.event,before.event);
        await denied(event);
        const next=await visible(await sync(),expected);
        assert.ok(next.event_id!==event.event_id && next.object_version>event.object_version);
        assert.deepEqual(await view(next),{type:'build',size:releaseHead.size});
        await site.revoke(qa);
        await denied(next);
        await visible(await sync(),{allow:null,hide:['qa','release-candidate']});
        return {sha256:store.sha256,staleBuildDenied:true,startDenied:true};
      });
    }finally{native?.close();await host.close();}
  });
}

export function shnir(){
  return withProduct(async({db,connect,project})=>{
    const root=mkdtempSync(join(db.root,'reports-'));
    const f=await seedReport(root),installation='shnir-tide';
    return reports(root,false,async api=>{
      assert.equal(await api.local(f.admin,'version'),5);
      const native=writer(join(root,'shnir.db'));
      try{
        const feed=installSQLite(native,channel('shnir',installation));
        const adapter=reportBridge({installation,project,call:api.call});
        const targets=scopes(project);
        const site=await connect({installation,kind:'shnir',local_id:'artist',local_project:project,
          targets,adapter,prove:()=>adapter.identify(f.operator),inventory:{authorship:['artist']}});
        await site.setMode('pilot');
        await site.setMode('managed');
        await site.grant(targets[0]);
        const service=adapterProduct({feed,site,adapter});
        const login=await site.login();
        await service.signIn(login);
        const user=await adapter.signIn(site,login);
        await assert.rejects(user.run('dump',{event:f.files.event,file:'private-dump'}),{code:'denied'});
        const submit=async(actor_id,project)=>{
          const {token}=await api.local(f.admin,'issue',{actor_id,role:'ingest',rotate:true,expires:f.expires},project);
          const result=await api.local(token,'ingest',{event:marker(),marker:marker()},project);
          assert.equal(result.status,202);
        };
        await submit('north-sender','north');
        assert.equal(native.prepare('SELECT seq FROM activity_stream').get().seq,0);
        await submit('sender',project);
        return await inspect(root,native,feed,service,site.subject,async({sync,visible,denied,view})=>{
          const expected={allow:'summary',hide:[]};
          const event=await visible(await sync(),expected);
          assert.deepEqual(await view(event),{type:'summary',items:[{severity:'error',count:3}]});
          site.stopAdapter();
          await denied(event);
          await visible(await sync(),{allow:null,hide:['summary']});
          await site.startAdapter();
          await service.signIn(await site.login());
          assert.deepEqual(await visible(await sync(),expected),event);
          await site.revoke(targets[0]);
          await denied(event);
          return {sha256:api.sha256,noRaw:true,isolated:true,reconnected:true};
        });
      }finally{native.close();}
    });
  });
}
