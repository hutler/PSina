// A03. Separate origins, independent server sessions, one human and one browser profile.
import assert from 'node:assert/strict';
import {randomBytes,X509Certificate,createHash} from 'node:crypto';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {chromium} from 'playwright-core';
import {withAccounts,totp,exchange} from './account-lab.mjs';
import {startWeb} from '../examples/oidc/web.mjs';
import {nativeLogin} from '../examples/oidc/native.mjs';

let stage='startup';
async function origin(host) {
  const listener=createServer();
  listener.listen(0,host);
  await once(listener,'listening');
  const port=listener.address().port;
  await new Promise(resolve=>listener.close(resolve));
  return 'https://'+host+':'+port;
}
async function waitFor(test) {
  const deadline=Date.now()+18000;
  while(Date.now()<deadline) {
    if(await test())return;
    await sleep(120);
  }
  throw Error('A03 timeout');
}
const json=async page=>JSON.parse(await page.locator('body').innerText());
async function run({db,base,ca,client,command,bootstrap,key}) {
  const cert=readFileSync(join(db.root,'tls','cert.pem'));
  const tlsKey=readFileSync(join(db.root,'tls','key.pem'));
  const spki=createHash('sha256').update(new X509Certificate(cert).publicKey.export({format:'der',type:'spki'})).digest('base64');
  const link={studio:'tide',login:'owner',token:bootstrap('tide','owner')};
  const c=client();
  const {seed,challenge}=(await c.post('setup',link)).body;
  const password=randomBytes(32).toString('base64url');
  assert.equal((await c.post('activate',{...link,challenge,password,code:totp(seed)})).status,200);

  const services=[];
  const notices=[];
  let lose=true;
  const product=async host=>{
    const url=await origin(host);
    const redirectUri=url+'/callback';
    const {client_id:clientId,client_secret:clientSecret}=command('oidc-client','web',redirectUri,url+'/backchannel');
    const service=await startWeb({issuer:base,clientId,clientSecret,redirectUri,ca,cert,key:tlsKey,
      async acknowledge({sid,jti,duplicate}) {
        notices.push({clientId,sid,jti,duplicate});
        if(lose) {lose=false;return false;}
        return true;
      }});
    services.push(service);
    return {url,clientId};
  };
  let browser;
  try {
    stage='product startup';
    const a=await product('127.0.0.2');
    const b=await product('127.0.0.3');
    const cli=command('oidc-client','native','http://127.0.0.1/callback');
    const allowed=[base,a.url,b.url];
    browser=await chromium.launch({channel:'chrome',headless:true,
      args:['--ignore-certificate-errors-spki-list='+spki,'--no-proxy-server']});
    const context=await browser.newContext({serviceWorkers:'block'});
    let logins=0;
    let sharedCookie=false;
    await context.route('**/*',async route=>{
      const req=route.request(),u=new URL(req.url());
      if(!allowed.includes(u.origin) && !(u.protocol==='http:' && u.hostname==='127.0.0.1' && u.pathname==='/callback')){
        return route.abort();
      }
      const cookie=(await req.allHeaders()).cookie || '';
      if(u.origin!==base && cookie.includes('__Host-psina=')) sharedCookie=true;
      if(u.origin===base && u.pathname==='/auth/login') logins++;
      await route.continue();
    });
    const main=await context.newPage(), second=await context.newPage();
    for(const page of [main,second]) page.setDefaultTimeout(12000);
    const signIn=async (page,product,prompt=false)=>{
      await page.goto(product.url+'/login',{waitUntil:'commit'});
      if(prompt) {
        await page.locator('#guest').waitFor();
        const fill=(k,v)=>page.locator('#access [name='+k+']').fill(v);
        await fill('login',link.login);
        await fill('password',password);
        await fill('code',totp(seed,1));
        await page.locator('#submit').click();
      }
      await page.waitForURL(product.url+'/');
      const info=await json(page);
      assert(info.sid && info.sub);
      return info;
    };
    stage='first login via account';
    const first=await signIn(main,a,true);
    stage='second web login without password';
    const other=await signIn(second,b);
    assert(first.sub===other.sub && first.sid!==other.sid && logins===1);
    const jar=await context.cookies();
    assert.equal(new Set(jar.filter(x=>x.name.startsWith('__Host-')).map(x=>x.domain)).size,3);
    assert(!sharedCookie);
    stage='native system-browser loopback';
    const terminal=await context.newPage();
    const cliResult=await nativeLogin({issuer:base,clientId:cli.client_id,ca,
      openBrowser:async url=>{
        await terminal.goto(url,{waitUntil:'commit'});
        await terminal.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/callback\?/,{timeout:10000});
      }});
    assert(cliResult.claims.sub===first.sub && new Set([cliResult.claims.sid,first.sid,other.sid]).size===3);
    assert(logins===1 && !sharedCookie);
    console.log(JSON.stringify({sso:true,browser:browser.version(),clients:3,loginPrompts:logins,
      sharedCookie,distinctSids:true,loopback:true}));

    stage='planned key change';
    const staged=key('stage').kid;
    await db.migrator.query("UPDATE psina.oidc_keys SET published_at=clock_timestamp()-interval '6 seconds' WHERE state='staged'");
    key('activate',staged);
    const live=async (page,p,sid)=>{
      const response=await page.goto(p.url+'/');
      assert.equal(response.status(),200);
      assert((await json(page)).sid===sid);
    };
    await live(main,a,first.sid);
    await live(second,b,other.sid);

    stage='local exit and lost acknowledgement';
    const local=await main.evaluate(async()=> (await fetch('/logout',{method:'POST'})).json());
    assert(local.revoked);
    assert.equal((await main.goto(a.url+'/')).status(),401);
    await live(second,b,other.sid);
    await waitFor(()=>notices.length>0);
    const status=()=>command('oidc-status').clients;
    assert.equal(status().find(x=>x.client_id===a.clientId).pending,1);
    assert(notices[0].sid===first.sid && notices[0].clientId===a.clientId);
    stage='retry keeps new product session';
    const replacement=await signIn(main,a);
    assert(replacement.sid!==first.sid && logins===1);
    await waitFor(()=>notices.length>=2);
    assert(notices[1].duplicate && notices[0].jti===notices[1].jti);
    await waitFor(async()=> (await db.migrator.query('SELECT count(*)::int AS n FROM psina.logout_queue WHERE ack_at IS NULL')).rows[0].n===0);
    await live(main,a,replacement.sid);
    await live(second,b,other.sid);

    stage='global exit during delayed directory response';
    // Hold a real, authorized response until the user signs out. A late
    // reply must neither prevent logout nor restore the old navigation.
    await main.addInitScript(origin=>{
      if(location.origin!==origin)return;
      const request=window.fetch.bind(window);
      const held=Promise.withResolvers();
      window.fetch=async (...args)=>{
        const reply=await request(...args);
        if(reply.url===origin+'/api/v1/whoami'){
          window.directoryStatus=reply.status;
          window.releaseDirectory=held.resolve;
          await held.promise;
        }
        return reply;
      };
    },base);
    await main.goto(base+'/account');
    await main.locator('#account').waitFor();
    await main.waitForFunction(()=>window.directoryStatus===200);
    assert.equal(await main.locator('main').getAttribute('aria-busy'),null);
    main.once('dialog',d=>d.accept());
    const before=Date.now();
    await main.locator('#logout-all').click();
    await main.locator('#guest').waitFor();
    await main.evaluate(()=>window.releaseDirectory());
    stage='global exit, propagation and delayed menu';
    await main.locator('#status').waitFor();
    const text=await main.locator('#status').innerText();
    assert(text.includes(a.url) && text.includes(b.url));
    const api=await exchange(base+'/oidc/userinfo',ca,'GET',{Authorization:'Bearer '+cliResult.accessToken});
    assert.equal(api.status,401);
    await waitFor(()=>notices.some(x=>x.sid===replacement.sid) && notices.some(x=>x.sid===other.sid));
    await waitFor(async()=> (await db.migrator.query('SELECT count(*)::int AS n FROM psina.logout_queue WHERE ack_at IS NOT NULL')).rows[0].n===3);
    const elapsed=Date.now()-before;
    assert.equal(await main.locator('#menu button').count(),0);
    assert.equal((await main.goto(a.url+'/')).status(),401);
    assert.equal((await second.goto(b.url+'/')).status(),401);
    const clients=status();
    assert(clients.every(x=>!x.pending));
    assert.equal(clients.find(x=>x.client_id===a.clientId).confirmed,2);
    assert.equal(clients.find(x=>x.client_id===b.clientId).confirmed,1);
    const events=(await db.migrator.query('SELECT id FROM psina.auth_events WHERE action IN (\'oidc_login\',\'logout-all\') ORDER BY happened_at')).rows;
    assert.equal(events.length,5);
    console.log(JSON.stringify({localOnly:true,lostAckVisible:true,retrySameJti:true,globalDenied:true,
      globalElapsedMs:elapsed,deliveryMs:clients.filter(x=>x.backchannel).map(x=>x.max_delivery_ms),
      loginAndLogoutEvents:events.map(e=>e.id)}));
  } finally {
    await browser?.close();
    await Promise.all(services.map(service=>service.close()));
  }
}
// Playwright errors can include credentials, URL parameters or live cookies.
try { await withAccounts(run,{oidc:true}); }
catch { console.error('A03 failed at '+stage); process.exitCode=1; }
