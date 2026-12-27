import assert from 'node:assert/strict';
import {setTimeout as delay} from 'node:timers/promises';
import {exchange} from '../../scripts/account-lab.mjs';
import {action,apiPath,card,gone,inspectStorage,readWorkspace,ready,signIn,signOut,switchProject} from './ui.mjs';

const one='wiki-one',two='wiki-two',north='north-chat';
const service='#catalog [data-installation="wiki-one"]';
const adminApi='/api/v1/extensions/installations/wiki-one/';
const click=(page,selector)=>page.locator(selector).click();

// Playwright's route.fetch runs outside Chrome and does not inherit the
// browser's certificate pin. Use the same private CA as the API checks.
async function intercepted(ctx,route){
  const request=route.request();
  assert.equal(new URL(request.url()).origin,ctx.portal.origin);
  const {status,headers,raw}=await exchange(request.url(),ctx.lab.ca,request.method(),
    await request.allHeaders(),request.postDataBuffer());
  assert.equal(status,200);
  delete headers['content-length'];
  delete headers['transfer-encoding'];
  return {status,headers,json:JSON.parse(raw)};
}

async function operation(page,pathname,selector,expected=200){
  const [response]=await Promise.all([
    page.waitForResponse(r=>new URL(r.url()).pathname===pathname && r.request().method()!=='GET'),
    click(page,selector)
  ]);
  assert.equal(response.status(),expected,pathname);
  assert.match(response.headers()['cache-control'],/no-store/);
  return response;
}

export async function matrix(ctx,{session,photo}){
  const results=[];
  for(const [role,projects,ids] of [
    ['newstaff',[],[]],['lead',['tide'],[one,two]],['admin',['north','tide'],[two]],
    ['anna',['north','tide'],[two]],['ilya',['tide'],[two]]
  ]){
    const {page,close}=await session();
    try {
      const initial=await signIn(ctx,page,ctx.people[role]);
      assert.equal(initial.admin,role==='admin');
      assert.deepEqual(initial.projects.map(p=>p.id).sort(),projects);
      assert.equal(initial.project,projects.length===1?'tide':null);
      if(projects.length===2){
        assert.deepEqual(initial.cards,[]);
        await switchProject(page,'tide');
      }
      const data=await readWorkspace(page);
      await ready(page,ids.length?card(two):'#empty');
      assert.equal(await page.locator('#services').isVisible(),role==='admin');
      assert.deepEqual(data.cards.map(c=>c.id).sort(),ids);
      assert.deepEqual(data.preferences.order.slice().sort(),ids);
      assert.deepEqual(data.preferences.hidden,[]);
      const shown=await page.locator('#cards [data-installation]').evaluateAll(nodes=>nodes.map(n=>n.dataset.installation));
      assert.deepEqual(shown.sort(),ids);
      assert.equal(new Set(data.cards.map(c=>c.name)).size,ids.length);
      for(const entry of data.cards){
        assert.deepEqual(Object.keys(entry).sort(),['can_open','description','id','name','product','state','template']);
        assert.ok(entry.can_open && entry.state==='active');
        const text=await page.locator(card(entry.id)).innerText();
        assert.ok(text.includes(entry.name.split(' · ')[0]) && text.includes(entry.id) && text.includes(entry.description));
      }
      for(const item of ['profile','security','requests']){
        await ready(page,'#'+item);
        assert.equal(await page.locator('#'+item).getAttribute('href'),ctx.lab.base+'/account#'+item);
      }
      const serialized=JSON.stringify(data)+await page.content();
      for(const forbidden of [one,two,north].filter(id=>!ids.includes(id)))
        assert.ok(!serialized.includes(forbidden),'Hidden installation disclosed');
      if(!projects.includes('north'))assert.ok(!/\bnorth\b/i.test(serialized));
      const operator=await page.evaluate(async endpoint=>{
        const headers={'X-PSina':'1'};
        const {csrf}=await (await fetch(endpoint,{headers})).json();
        const r=await fetch(endpoint+'/management?project=tide',{headers:{...headers,'X-CSRF':csrf}});
        return {status:r.status,data:(await r.json()).data};
      },apiPath);
      assert.equal(operator.status,role==='admin'?200:403);
      if(role==='admin')assert.deepEqual(operator.data.services.map(x=>x.id).sort(),[one,two]);
      else assert.deepEqual(operator.data,{});
      await photo(page,'role-'+role);
      results.push({role,projects:projects.length,visible:ids.length,management:operator.status});
    } finally {await close();}
  }
  return {matched:results.length,roles:results};
}

async function management(ctx,page){
  await signIn(ctx,page,ctx.people.admin);
  await switchProject(page,'tide');
  await click(page,'#services');
  await ready(page,'#connect');
}

async function plan(page,state){
  await click(page,'#connect');
  await ready(page,'#dialog');
  await page.locator('#installation').selectOption(one);
  await page.locator('#state').selectOption(state);
  if(state==='active'){
    await page.locator('#audience').selectOption('team');
    await page.locator('input[name=permission][value="article.read"]').check();
  }
  const response=await operation(page,adminApi+'plan','#plan');
  const {data}=await response.json();
  assert.equal(data.state,state);
  assert.equal(data.approval_required,state==='active');
  await ready(page,'#apply');
  return data;
}

export async function expand(ctx,{session}){
  const {page,close}=await session();
  const {first,people}=ctx;
  try {
    await first.login(people.ilya,403);
    await management(ctx,page);
    const original=await first.status();
    await plan(page,'active');
    await click(page,'#cancel');
    await gone(page,'#dialog');
    assert.deepEqual(await first.status(),original);
    await plan(page,'active');
    // Independent operator changes the policy while a plan is open.
    await first.transition('active',{permissions:[]});
    await first.sync();
    await operation(page,adminApi+'apply','#apply',409);
    await ready(page,'#dialog-notice');
    assert.match(await page.locator('#dialog-notice').innerText(),/изменил/i);
    await gone(page,'#apply');
    await click(page,'#close');
    await page.reload();
    await ready(page,card(two));
    await click(page,'#services');
    const fresh=await plan(page,'active');
    assert.equal(fresh.audience,'team');
    assert.deepEqual(fresh.permissions,['article.read']);
    const pending=await operation(page,adminApi+'apply','#apply',202);
    const proposal=(await pending.json()).request_id;
    const request=pending.request().postDataJSON();
    assert.equal(request.plan_digest,fresh.plan_digest);
    await ready(page,service+'[data-pending="true"]');
    await first.login(people.ilya,403);
    const after=await first.approve(request);
    assert.equal(after.proposal_id,proposal);
    const {rows}=await ctx.lab.db.migrator.query(`SELECT h.actor_id,h.details->>'audience' audience,
      h.details->>'pending' pending,h.details->>'state' state
      FROM psina.extension_history h JOIN psina.extension_outbox USING(request_id)
      WHERE h.installation_id='wiki-one' AND h.operation='extensions/installations/{id}/apply'
      AND (h.request_id=$1::uuid OR h.details->>'proposal_id'=$1::uuid::text)
      ORDER BY h.request_id=$1::uuid DESC`,[proposal]);
    assert.deepEqual(rows,[
      {actor_id:people.admin.id,audience:'team',pending:'true',state:'active'},
      {actor_id:people.lead.id,audience:'team',pending:null,state:'active'}
    ]);
    assert.equal(after.audience,'team');
    assert.equal(after.state,'active');
    await first.sync();
    await first.login(people.ilya);
    return {cancelled:true,conflict:409,pending:202,approvedByProjectLead:true,auditMatches:rows.length};
  } finally {await close();}
}

async function save(page,selector){
  const response=await operation(page,apiPath+'/preferences',selector);
  return (await response.json()).data;
}

export async function layout(ctx,{session,photo}){
  const {page,close}=await session();
  const {first,people}=ctx;
  try {
    await signIn(ctx,page,people.ilya);
    await ready(page,card(one));
    await click(page,'#customize');
    const prefs=(id,op)=>'#dialog '+action(id,op);
    assert.deepEqual((await save(page,prefs(one,'down'))).order,[two,one]);
    assert.deepEqual((await save(page,prefs(one,'up'))).order,[one,two]);
    assert.deepEqual((await save(page,prefs(one,'hide'))).hidden,[one]);
    assert.deepEqual((await save(page,prefs(one,'show'))).hidden,[]);
    await save(page,prefs(two,'hide'));
    assert.deepEqual((await save(page,'#reset')).hidden,[]);
    if(!await page.locator('#dialog').isVisible())await click(page,'#customize');
    await save(page,prefs(one,'hide'));
    await click(page,'#close');
    await gone(page,card(one));
    await signOut(ctx,page);
    const data=await signIn(ctx,page,people.ilya);
    assert.deepEqual(data.preferences.hidden,[one]);
    await gone(page,card(one));
    await ready(page,card(two));
    await photo(page,'personal-layout');
    // Use the ordinary product URL directly without a workspace open action.
    await visit(page,first,people.ilya,()=>page.goto(first.origin+'/',{waitUntil:'commit'}));
  } finally {await close();}
}

async function visit(page,site,person,go){
  const n=site.visitors.length;
  await go();
  await page.waitForURL(u=>u.origin===site.origin && u.pathname==='/callback');
  assert.match(await page.locator('body').innerText(),/Product session verified/);
  assert.equal(site.visitors.length,n+1);
  assert.equal(site.visitors.at(-1),person.id);
}

export async function contextChange(ctx,{session}){
  const {page,context,close}=await session();
  const {people,first,portal}=ctx;
  try {
    await signIn(ctx,page,people.anna);
    await switchProject(page,'tide');
    assert.deepEqual((await readWorkspace(page)).preferences.hidden,[]);
    await ready(page,card(one));
    const opens=[];
    page.on('response',response=>{
      const {origin,pathname}=new URL(response.url());
      if(origin===portal.origin && pathname.startsWith('/go/'))opens.push({pathname,status:response.status()});
    });
    await visit(page,first,people.anna,()=>click(page,card(one)+' [data-action=open]'));
    assert.ok(opens.length===1 && opens[0].status===303 && /^\/go\/[A-Za-z0-9_-]{43}$/.test(opens[0].pathname));
    await page.goto(portal.origin+'/');
    await ready(page,card(two));
    const held=Promise.withResolvers(),release=Promise.withResolvers();
    await page.route(portal.origin+apiPath+'/select',async route=>{
      try {
        const response=await intercepted(ctx,route);
        held.resolve(response.json.data.project);
        await release.promise;
        await route.fulfill(response).catch(()=>{});
      } catch(e) {held.reject(e);await route.abort().catch(()=>{});}
    },{times:1});
    try {
      await page.locator('#project').selectOption('north');
      assert.equal(await Promise.race([held.promise,delay(12000,null,{ref:false})]),'north');
      await gone(page,card(one));
      await switchProject(page,'tide');
    } finally {release.resolve();}
    await delay(350);
    await ready(page,card(one));
    assert.ok(!(await page.content()).includes(north));
    await switchProject(page,'north');
    const history=await context.newPage();
    await history.goto(portal.origin+'/');
    await ready(history,card(north));
    await history.goto(ctx.lab.base+'/account');
    const older=await context.newPage();
    await older.goto(portal.origin+'/');
    await ready(older,card(north));
    await page.bringToFront();
    await signOut(ctx,page);
    const data=await signIn(ctx,page,people.newstaff);
    assert.deepEqual(data.projects,[]);
    await ready(page,'#empty');
    const clean=async p=>{
      await p.waitForFunction(()=>document.querySelector('#empty') || document.querySelector('#login'));
      const dom=await p.content();
      assert.ok([people.anna.id,'anna',one,two,north].every(id=>!dom.includes(id)));
      await inspectStorage(p);
    };
    await older.bringToFront();
    await clean(older);
    await history.bringToFront();
    await history.goBack();
    assert.equal(new URL(history.url()).origin,portal.origin);
    await clean(history);
    await page.bringToFront();
    assert.equal((await readWorkspace(page)).person.id,people.newstaff.id);
    return {staleDiscarded:true,oldTabCleared:true,historyCleared:true};
  } finally {await close();}
}

export async function faults(ctx,{session,photo}){
  const {page,close}=await session();
  const {lab,first,people,portal}=ctx;
  const endpoint=portal.origin+apiPath;
  try {
    await signIn(ctx,page,people.lead);
    await lab.db.migrator.query(`UPDATE psina.adapter_streams SET last_contact=clock_timestamp()-interval '95 seconds'
      WHERE installation_id='wiki-one'`);
    await page.reload();
    await ready(page,card(one));
    const unavailable=(await readWorkspace(page)).cards.find(c=>c.id===one);
    assert.equal(unavailable.state,'unavailable');
    assert.equal(unavailable.can_open,false);
    assert.match(await page.locator(card(one)).innerText(),/недоступ|нет связи|нет ответа/i);
    assert.equal(await page.locator(card(one)+' [data-action=open]:enabled').count(),0);
    await photo(page,'source-unavailable');
    await first.sync();
    await page.route(endpoint,route=>route.fulfill({status:503,json:{
      schema_version:1,state:'unavailable',reason:'unavailable',data:{}
    }}),{times:1});
    await page.reload();
    await ready(page,'#retry');
    await gone(page,card(one));
    await photo(page,'retry');
    await click(page,'#retry');
    await ready(page,card(one)+' [data-action=open]:enabled');
    // Controlled malformed responses are scoped to this page. The real BFF
    // cannot emit an arbitrary destination or an unsupported template.
    const markup='<b data-probe="foreign">untrusted</b>';
    await page.route(endpoint,async route=>{
      const response=await intercepted(ctx,route),{json}=response;
      json.data.cards.find(c=>c.id===one).description=markup;
      json.data.cards.find(c=>c.id===two).template='foreign-frame';
      await route.fulfill(response);
    },{times:1});
    await page.reload();
    await ready(page,card(one));
    assert.ok((await page.locator(card(one)).innerText()).includes(markup));
    assert.equal(await page.locator('[data-probe=foreign],iframe,embed,object').count(),0);
    await gone(page,card(two));
    await page.reload();
    await ready(page,card(two));
    let escaped=false;
    await page.route('https://unapproved.invalid/**',route=>{escaped=true;return route.abort();});
    await page.route(endpoint+'/open',async route=>{
      const response=await intercepted(ctx,route),{json}=response;
      json.data.url='https://unapproved.invalid/';
      await route.fulfill(response);
    },{times:1});
    await operation(page,apiPath+'/open',card(two)+' [data-action=open]');
    await delay(350);
    assert.ok(!escaped && new URL(page.url()).origin===portal.origin);
    return {unavailable:true,retry:true,markupIsText:true,unknownTemplateRemoved:true,unsafePathRefused:true};
  } finally {await close();}
}

export async function pause(ctx,{session}){
  const operator=await session(),artist=await session();
  const {first,people}=ctx;
  try {
    await signIn(ctx,artist.page,people.anna);
    await switchProject(artist.page,'tide');
    await ready(artist.page,card(one));
    await management(ctx,operator.page);
    const proposed=await plan(operator.page,'paused');
    assert.ok(proposed.withdraw_existing);
    const response=await operation(operator.page,adminApi+'apply','#apply');
    const paused=await response.json();
    assert.ok(paused.data.waiting);
    const audit=await ctx.lab.db.migrator.query(`SELECT actor_id FROM psina.extension_history
      JOIN psina.extension_outbox USING(request_id) WHERE request_id=$1
      AND operation='extensions/installations/{id}/apply' AND installation_id='wiki-one'
      AND details->>'state'='paused' AND details->>'waiting'='true'`,[paused.request_id]);
    assert.deepEqual(audit.rows,[{actor_id:people.admin.id}]);
    await ready(operator.page,service+'[data-waiting=true]');
    await first.login(people.anna,400);
    await artist.page.bringToFront();
    await gone(artist.page,card(one));
    await ready(artist.page,card(two));
    assert.deepEqual((await readWorkspace(artist.page)).cards.map(x=>x.id),[two]);
    await first.sync();
    for(let i=0;i<80 && (await first.status()).waiting;i++)await delay(100);
    assert.equal((await first.status()).waiting,false);
    await operator.page.bringToFront();
    await operator.page.reload();
    await ready(operator.page,card(two));
    await click(operator.page,'#services');
    await ready(operator.page,service+'[data-state=paused]');
    assert.equal(await operator.page.locator(service+'[data-waiting=true]').count(),0);
    return {hiddenAfterPause:true,deniedAfterPause:true,withdrawalAcknowledged:true,auditMatches:audit.rowCount};
  } finally {
    await operator.close();
    await artist.close();
  }
}
