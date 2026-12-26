import {seed} from './lode-depot.mjs';
import {testWork} from './lode-work.mjs';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {gateway} from '../adapters/lode/login.mjs';
import assert from 'node:assert/strict';
import {withProduct} from './product-lab.mjs';
import {lodeServer,spare} from './lode-server.mjs';

await withProduct(async lab=>{
  const {db,connect,artists}=lab;
  const servers=[];
  try {
    for(const name of ['a','b']) {
      const server=await lodeServer(db,name);
      servers.push(server);
      server.compare=await seed(server);
      const {installation,local_id,prove,adapter,original,api,admin}=server;
      const redirectUri='https://127.0.0.1:'+await spare()+'/callback';
      const site=await connect({name,installation,local_id,prove,redirectUri,adapter});
      const {subject}=site;
      site.loginTarget=site.targets[0];
      server.site=site;
      const pem=kind=>readFileSync(join(db.root,'tls',kind+'.pem'));
      server.gateway=await gateway({adapter,site,tls:{key:pem('key'),cert:pem('cert')}});
      server.origin=server.gateway.origin;
      await adapter.link(local_id,subject);
      await assert.rejects(adapter.link('0'+local_id,subject));
      await assert.rejects(adapter.link('9007199254740993',subject));
      await assert.rejects(adapter.link(local_id,subject+'X'));
      await assert.rejects(adapter.link('1',subject));
      await site.setMode('pilot');
      const who=token=>api('/auth/whoami',{token});
      assert.equal((await who(original)).status,401);
      assert.equal((await who(admin)).status,200);
      await site.setMode('managed');
      assert.equal((await who(admin)).status,401);
      assert.equal((await who(original)).status,401);
      await assert.rejects(server.login());
      const login=await site.login();
      await assert.rejects(adapter.signIn(site,login));
      const grants=await site.grant();
      const other=await site.login(artists[name==='a'?'b':'a']);
      await assert.rejects(adapter.signIn(site,other));
      const session=await adapter.signIn(site,login);
      const me=await adapter.whoami(session.token);
      assert.equal(me.principal.name,server.userName);
      assert.equal(me.principal.sso,'before@example.test');
      assert.deepEqual(me.scopes,['read']);
      assert.equal((await api('/tokens',{token:session.token})).status,401);
      server.session=session;
      server.who=who;
      await testWork(server);
      console.log(JSON.stringify({installation,link:site.link_id,
        grants:grants.map(g=>g.id),local_id,subject,legacyDenied:true,whoami:true}));
    }
    const [a,b]=servers;
    assert.notEqual(a.site.subject,b.site.subject);
    await (await import('./lode-browser.mjs')).testBrowser(a,db,artists.a);
    await (await import('./lode-cli.mjs')).testCli(servers,db);
    assert.equal((await b.who(a.session.token)).status,401);
    assert.equal((await a.who(b.session.token)).status,401);
    assert.equal((await b.who(b.session.token)).status,401,'idle token after regrant');
    if(process.env.RUN_DESK==='1') await (await import('./lode-desk.mjs')).testDesk(servers,db);
    if(process.env.RUN_UE==='1') await (await import('./lode-unreal.mjs')).testUnreal(servers,db);
    if(process.env.PSINA_MAINTENANCE==='1' && !process.env.RUN_DESK){
      await b.site.sync();
      await (await import('./maintenance.mjs')).exerciseMaintenance({lab:lab.lab,site:a.site});
    }
    for(const {adapter,site,session,original,who,login,local_id,compare} of servers) {
      await site.revoke(site.loginTarget);
      assert.equal((await who(session.token)).status,401);
      await site.setMode('standalone');
      assert.equal((await who(session.token)).status,401);
      assert.equal((await who(original)).status,401);
      assert.equal(await adapter.identify(await login()),local_id);
      console.log(JSON.stringify({installation:site.installation,revoke:true,rollback:true,...await compare()}));
    }
  } finally {for(const server of servers) {await server.gateway?.close();await server.close();}}
});
