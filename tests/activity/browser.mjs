// Real HTTPS workspace, OIDC provider and two project memberships from A18.
// Product events and the object-level decisions come from the A20 fixture.
import assert from 'node:assert/strict';
import {createHash,X509Certificate} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {chromium} from 'playwright-core';
import {exchange} from '../../scripts/account-lab.mjs';
import {withWorkspace} from '../workspace/lab.mjs';
import {apiPath,inspectStorage,ready,signIn,switchProject} from '../workspace/ui.mjs';
import {fixture} from './fixture.mjs';

const endpoint=apiPath+'/activity';
const one='wiki-one',two='wiki-two',north='north-chat';
const source='#activity-source', widgets='#activity-widgets', list='#activity-list';
const blocked='hidden-visibility-control';
const click=(page,selector)=>page.locator(selector).click();
const ids=result=>result.items.map(x=>x.id);
let stage='setup';

async function count(page,total,rows=Math.min(20,total),timeout=15000){
  await page.waitForFunction(({total,rows})=>
    document.querySelector('#activity-count')?.textContent===String(total) &&
    document.querySelectorAll('#activity-list li').length===rows,{total,rows},{timeout});
  assert.ok(!(await page.content()).includes(blocked));
}

async function feed(page,action,test){
  const [response]=await Promise.all([page.waitForResponse(r=>
    new URL(r.url()).pathname===endpoint && test(r.request().postDataJSON())),action()]);
  assert.equal(response.status(),200);
  assert.match(response.headers()['cache-control'],/no-store/);
  const text=await response.text();
  assert.ok(!text.includes(blocked));
  const {data}=JSON.parse(text);
  await count(page,data.total,data.items.length);
  return data;
}

async function post(page,body,path=endpoint){
  return page.evaluate(async({body,path,apiPath})=>{
    const headers={'X-PSina':'1'};
    const {csrf}=await (await fetch(apiPath,{headers})).json();
    const response=await fetch(path,{method:'POST',body:JSON.stringify(body),
      headers:{...headers,'X-CSRF':csrf,'Content-Type':'application/json'}});
    return {status:response.status,data:(await response.json()).data};
  },{body,path,apiPath});
}

// Hold a real response until the tab has replaced the requesting view.
// A canceled request may be impossible to fulfill, which is also safe.
async function delayed(ctx,page,leave,poll){
  const url=ctx.portal.origin+endpoint;
  const arrived=Promise.withResolvers(),release=Promise.withResolvers(),done=Promise.withResolvers();
  async function handle(route){
    const req=route.request();
    const body=req.postDataJSON();
    if(poll?!poll(body):body.source!=='files')return route.continue();
    try {
      const {status,headers,raw}=await exchange(url,ctx.lab.ca,'POST',await req.allHeaders(),req.postDataBuffer());
      assert.equal(status,200);
      assert.ok(JSON.parse(raw).data.total>0);
      arrived.resolve();
      await release.promise;
      delete headers['content-length'];
      delete headers['transfer-encoding'];
      await route.fulfill({status,headers,body:raw}).catch(()=>{});
    }catch(error){arrived.reject(error);await route.abort().catch(()=>{});}
    finally{done.resolve();}
  }
  await page.route(url,handle);
  try{
    if(!poll)await page.locator(source).selectOption('files');
    await Promise.race([arrived.promise,delay(12000,null,{ref:false}).then(()=>{throw Error('interception');})]);
    await leave();
  }finally{
    release.resolve();
    await page.unroute(url,handle);
  }
  await done.promise;
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve()))));
  if(!poll)assert.equal(await page.locator('#activity [data-source="files"]').count(),0);
}

async function run(ctx,fixture){
  const {lab,portal,people}=ctx;
  const dir=join(process.env.RUNNER_TEMP,'a20','ui');
  mkdirSync(dir,{recursive:true});
  const cert=new X509Certificate(readFileSync(join(lab.db.root,'tls','cert.pem')));
  const pin=createHash('sha256').update(cert.publicKey.export({format:'der',type:'spki'})).digest('base64');
  const browser=await chromium.launch({channel:'chrome',headless:true,
    args:['--ignore-certificate-errors-spki-list='+pin,'--no-proxy-server','--host-resolver-rules=MAP localhost 127.0.0.1']});
  let errors=0,unexpected=0;
  const screens=[];
  try {
    async function sign(actor){
      const session=await browser.newContext({locale:'ru-RU',viewport:{width:1440,height:960},serviceWorkers:'block'});
      session.setDefaultTimeout(18000);
      const page=await session.newPage();
      page.on('pageerror',()=>errors++);
      page.on('request',req=>{
        if(![portal.origin,lab.base].includes(new URL(req.url()).origin))unexpected++;
      });
      const data=await signIn(ctx,page,actor);
      assert.equal(data.activity,true);
      return page;
    }
    const page=await sign(people.anna);
    async function photo(name,width){
      await inspectStorage(page);
      await page.setViewportSize({width,height:960});
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1 &&
        !document.querySelector('#activity a,iframe,object,embed')));
      assert.ok(!/https?:|__Host-|Bearer |\beyJ[\w-]+\.|[?&](code|state)=/.test(await page.locator('body').innerText()));
      const bytes=await page.screenshot({fullPage:true,animations:'disabled',caret:'hide'});
      writeFileSync(join(dir,name+'.png'),bytes,{flag:'wx'});
      screens.push({file:name+'.png',width:bytes.readUInt32BE(16),height:bytes.readUInt32BE(20),
        sha256:createHash('sha256').update(bytes).digest('hex')});
    }
    stage='equal-time';
    const first=await feed(page,()=>switchProject(page,'tide'),b=>b.project==='tide');
    assert.equal(first.total,23);
    assert.deepEqual(first.counts,{files:22,shnir:1});
    assert.equal(first.items.length,20);
    assert.ok(first.next);
    assert.equal(first.items[0].source,'shnir');
    assert.equal(new Set(first.items.map(x=>x.occurred_at)).size,1);
    await photo('overview',1440);
    stage='poll-pagination';
    let second;
    await delayed(ctx,page,async()=>{
      second=await feed(page,()=>click(page,'#activity-next'),b=>Boolean(b.cursor));
    },body=>!body.source && !body.cursor);
    assert.equal(await page.locator(list+' li').count(),3);
    assert.equal(second.items.length,3);
    assert.equal(second.next,null);
    assert.equal(new Set([...ids(first),...ids(second)]).size,23);
    stage='poll-filter';
    await delayed(ctx,page,async()=>{
      await feed(page,()=>page.locator(source).selectOption('shnir'),b=>b.source==='shnir');
    },body=>Boolean(body.cursor));
    assert.equal(await page.locator(source).inputValue(),'shnir');
    assert.equal(await page.locator(list+' li').count(),1);
    await feed(page,()=>page.locator(source).selectOption(''),b=>!b.cursor && !b.source);
    await feed(page,()=>click(page,'#activity-next'),b=>Boolean(b.cursor));
    const again=await feed(page,()=>click(page,'#activity-first'),b=>!b.cursor && !b.source);
    assert.deepEqual(ids(again),ids(first));
    stage='hidden';
    await fixture.revoke(two,blocked);
    const unchanged=await post(page,{project:'tide'});
    assert.equal(unchanged.status,200);
    assert.equal(unchanged.data.total,23);
    assert.deepEqual(unchanged.data.counts,first.counts);
    assert.deepEqual(ids(unchanged.data),ids(first));
    stage='widgets';
    const widget=widgets+' [data-source="shnir"]';
    await click(page,widget+' .square');
    assert.equal(await page.locator(widget).count(),0);
    await count(page,23);
    const filtered=await feed(page,()=>page.locator(source).selectOption('shnir'),b=>b.source==='shnir');
    assert.equal(filtered.total,1);
    assert.deepEqual(ids(filtered),ids(first).slice(0,1));
    assert.equal(await page.locator(widget).count(),0);
    await photo('filtered',360);
    await page.locator('#activity-restore').focus();
    await page.keyboard.press('Enter');
    await ready(page,widget);
    await page.setViewportSize({width:1440,height:960});
    await feed(page,()=>page.locator(source).selectOption(''),b=>!b.source);
    stage='offline';
    await feed(page,()=>click(page,'#activity-next'),b=>Boolean(b.cursor));
    const stale=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint &&
      r.status()===403 && Boolean(r.request().postDataJSON().cursor));
    await fixture.offline(one,true);
    await stale;
    await count(page,22,20,10000);
    assert.ok(await page.locator('#activity-first').isHidden());
    assert.equal(await page.locator('#activity [data-source="shnir"],#activity option[value="shnir"]').count(),0);
    await fixture.offline(one,false);
    await count(page,23,20,10000);
    assert.equal(await page.locator(list+' [data-source="shnir"]').count(),1);
    stage='timeout';
    const lost=performance.now();
    const gate=Promise.withResolvers();
    const stall=async route=>{await gate.promise;await route.abort().catch(()=>{});};
    await page.route(portal.origin+endpoint,stall);
    let timeoutMs;
    try {
      await page.locator('#activity-retry').waitFor({state:'visible',timeout:10000});
      timeoutMs=Math.ceil(performance.now()-lost);
      assert.ok(timeoutMs<=10000);
      assert.equal(await page.locator('#activity [data-source]').count(),0);
      assert.equal(await page.locator('#activity-count').textContent(),'');
    } finally {
      gate.resolve();
      await page.unroute(portal.origin+endpoint,stall);
    }
    await count(page,23);
    stage='switch';
    await delayed(ctx,page,async()=>{
      await switchProject(page,'north');
      await count(page,1);
    });
    await ready(page,list+' [data-source="lode"]');
    assert.equal((await post(page,{project:'north',cursor:first.next})).status,403);
    await switchProject(page,'tide');
    await count(page,23);
    stage='revoke';
    const old=await post(page,{project:'tide',id:filtered.items[0].id},endpoint+'/open');
    assert.equal(old.status,200);
    assert.ok(/^\/go\/[A-Za-z0-9_-]{43}$/.test(old.data.url));
    const cookie=(await page.context().cookies(portal.origin)).map(c=>c.name+'='+c.value).join('; ');
    const started=performance.now();
    await fixture.revoke(one,'summary');
    const denied=await exchange(portal.origin+old.data.url,lab.ca,'GET',{cookie});
    assert.equal(denied.status,403);
    assert.ok(!denied.headers.location);
    await count(page,22,20,10000);
    const removedMs=Math.ceil(performance.now()-started);
    assert.ok(removedMs<=10000);
    assert.ok(!(await page.locator('#activity').innerText()).includes('Shnir'));
    stage='navigate';
    // The sample product in A18 has no /shares/ page. Stop before leaving
    // the workspace and inspect the actual, non-followed 303 from the BFF.
    const jumped=Promise.withResolvers();
    await page.route(portal.origin+'/go/*',async route=>{
      try{
        const req=route.request(),headers=await req.allHeaders();
        assert.equal(req.method(),'GET');
        const result=await exchange(req.url(),lab.ca,'GET',headers);
        assert.equal(result.status,303);
        const destination=new URL(result.headers.location);
        assert.ok(destination.origin===ctx.second.origin && /^\/shares\/file-\d+$/.test(destination.pathname));
        assert.ok(!destination.search && !destination.hash);
        assert.equal((await exchange(req.url(),lab.ca,'GET',headers)).status,403);
        await route.fulfill({status:200,contentType:'text/plain',body:'verified'});
        jumped.resolve();
      }catch(error){jumped.reject(error);await route.abort().catch(()=>{});}
    },{times:1});
    // route.fulfill completes before the browser commits the replacement
    // document. Wait for the navigation and the marker, not a fixed delay.
    await Promise.all([
      page.waitForURL(u=>u.origin===portal.origin && /^\/go\/[A-Za-z0-9_-]{43}$/.test(u.pathname),{waitUntil:'load'}),
      page.locator(list+' button').first().click(),
      Promise.race([jumped.promise,delay(18000,null,{ref:false}).then(()=>{throw Error('jump');})])]);
    await page.getByText('verified',{exact:true}).waitFor({state:'visible'});
    stage='logout';
    await page.goto(portal.origin+'/');
    await count(page,22);
    await delayed(ctx,page,async()=>{
      await click(page,'#logout');
      await ready(page,'#login');
    });
    assert.equal(await page.locator('#activity').count(),0);
    await inspectStorage(page);
    stage='other-person';
    const other=await sign(people.ilya);
    await count(other,0);
    assert.equal(await other.locator('#activity [data-source]').count(),0);
    await fixture.grant({installation:two,person:people.ilya.id,id:'other-file'});
    await count(other,1);
    await inspectStorage(other);
    assert.equal(errors,0);
    assert.equal(unexpected,0);
    assert.ok(!lab.logs().includes(blocked));
    const report={test:'T208',os:process.platform,node:process.version,browser:browser.version(),
      commit:process.env.GITHUB_SHA,identity:'OIDC',sources:'fixture',screens,errors,unexpected,
      tiedPages:[20,3],hiddenInvariant:true,widgetIndependent:true,offlineRecovery:true,
      removedMs,timeoutMs,pollDuringFilter:true,pollDuringPagination:true,staleCursorReset:true,
      staleProjectDiscarded:true,staleLogoutDiscarded:true,redirectVerified:true};
    writeFileSync(join(dir,'report.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
    console.log(JSON.stringify({test:'T208',removedMs,screens:screens.length,errors,unexpected}));
  }finally{await browser.close();}
}

try{
  await withWorkspace(async ctx=>{
    await ctx.portal.stop();
    await ctx.first.transition('active',{audience:'team'});
    await ctx.first.sync();
    const person=ctx.people.anna.id;
    const time=new Date(Date.now()-60000).toISOString();
    const bindings=[[one,'shnir','tide'],[two,'files','tide'],[north,'lode','north']]
      .map(([installation,source,project])=>({installation,source,project,studio:'tide'}));
    const grants=[
      {installation:one,person,id:'summary',time},
      ...Array.from({length:22},(_,index)=>({installation:two,person,id:'file-'+index,time})),
      {installation:two,person:ctx.people.ilya.id,id:blocked,time},
      {installation:north,person,id:'revision',time}
    ];
    const env=fixture({bindings,grants});
    try{
      await ctx.portal.start(env.activity);
      await run(ctx,env);
    }finally{
      await ctx.portal.stop();
      await env.close();
    }
  });
}catch(error){
  const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,6).map(m=>m[1]+':'+m[2]);
  const numeric=n=>Number.isSafeInteger(n) && n>=0 && n<=599?n:undefined;
  console.error(JSON.stringify({test:'T208',stage,frames,actual:numeric(error.actual),expected:numeric(error.expected)}));
  process.exitCode=1;
}
