// T185. Start with a pinned address only, after the fixed A18 role matrix.
// The product proves its own identity and a second human confirms the plan.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {createClient} from '../../examples/oidc/client.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {api} from '../../scripts/api-lab.mjs';
import {peer} from '../../scripts/mtls.mjs';
import {withProbe} from '../extensions/trust.mjs';
import {action,gone,ready,signIn,switchProject} from './ui.mjs';

const name='wiki-leads';
const registry='/api/v1/extensions/installations';
const endpoint=registry+'/'+name+'/';
const service='#catalog [data-installation="'+name+'"]';
const right='input[name="permission"][value="article.read"]';
const click=(page,selector)=>page.locator(selector).click();

async function submit(page,target,button,status){
  const [response]=await Promise.all([
    page.waitForResponse(r=>new URL(r.url()).pathname===target && r.request().method()==='POST'),
    click(page,button)
  ]);
  assert.equal(response.status(),status,target);
  const payload=response.request().postDataJSON();
  const {data}=await response.json();
  return {payload,data};
}

async function flow({lab,people,portal},page,channel,photo,probe){
  const registration=await probe.prepare();
  const admin=api(lab,people.admin),lead=api(lab,people.lead);
  const state=async()=> (await admin(endpoint+'status',{})).data;
  const wire=async(action,body={})=>{
    const response=await channel.post(name,{schema_version:1,action,...body});
    assert.equal(response.status,200,action);
    return response.body;
  };
  async function sync(){
    const {event_id,sequence,generation,pending,assignments}=await wire('snapshot');
    assert.deepEqual(pending,[]);
    assert.deepEqual(assignments,[]);
    if(event_id)assert.ok((await wire('ack',{event_id,sequence,generation,results:[]})).ok);
  }
  await signIn({lab,portal},page,people.admin);
  await switchProject(page,'tide');
  await click(page,'#services');
  await ready(page,service+'[data-state="prepared"]');
  await click(page,'#connect');
  await page.locator('#installation').selectOption(name);
  await page.locator('#owner').fill(people.admin.id);
  await page.locator('#local-project').fill('articles');
  await page.locator('#audience').selectOption('leads');
  await click(page,'#add-target');
  await page.locator('[name=operation]').selectOption('article.read');
  await page.locator('[name=object_id]').fill('manual');
  await page.locator('[name=local_role]').fill('editorial-reader');
  await click(page,'#plan');
  await ready(page,'#apply');
  const review=await page.locator('#dialog').innerText();
  assert.ok(review.includes('editorial-reader') && review.includes('manual') && review.includes('articles'));
  const draft=await submit(page,registry,'#apply',200);
  assert.equal(draft.data.state,'draft');
  assert.equal(draft.data.audience,'leads');
  assert.deepEqual(draft.payload.targets,[{object_type:'article',operation:'article.read',
    object_id:'manual',local_role:'editorial-reader'}]);
  const {rows:[target]}=await lab.db.migrator.query(`SELECT t.local_role,m.local_id FROM psina.access_targets t
    JOIN psina.project_maps m USING(installation_id,project_id)
    WHERE t.installation_id=$1 AND t.object_id='manual' AND t.operation='article.read'`,[name]);
  assert.deepEqual(target,{local_role:'editorial-reader',local_id:'articles'});

  const manage='#catalog '+action(name,'manage');
  await ready(page,service+'[data-state="draft"]');
  await click(page,manage);
  assert.ok(await page.locator('#plan').isDisabled());
  await click(page,'#close');
  const stranger=await peer(lab,'d').post(name,{schema_version:1,action:'probe'});
  assert.equal(stranger.status,403);
  assert.ok((await wire('probe')).ok);
  const refresh=async()=>{
    const [result]=await Promise.all([
      page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/workspace/management'),
      click(page,'#refresh')
    ]);
    assert.ok(result.ok());
    await gone(page,'#view[aria-busy]');
  };
  await refresh();
  await click(page,manage);
  assert.equal(await page.locator('#state').inputValue(),'verified');
  await page.locator(right).check();
  // Fail only the first planning request. The retry must retain the user's
  // selection and make no write before confirmation.
  await page.route(portal.origin+endpoint+'plan',route=>route.fulfill({status:503,
    json:{schema_version:1,state:'unavailable',reason:'unavailable',data:{}}}),{times:1});
  await submit(page,endpoint+'plan','#plan',503);
  await ready(page,'#dialog-notice #retry');
  assert.equal((await state()).state,'draft');
  assert.ok(await page.locator(right).isChecked());
  assert.equal(await page.locator('#audience').inputValue(),'leads');
  const verified=await submit(page,endpoint+'plan','#retry',200);
  assert.deepEqual(verified.data.permissions,['article.read']);
  await submit(page,endpoint+'apply','#apply',200);
  await ready(page,service+'[data-state="verified"]');
  await click(page,manage);
  await page.locator('#state').selectOption('active');
  assert.ok(await page.locator(right).isChecked() && await page.locator(right).isDisabled());
  const plan=await submit(page,endpoint+'plan','#plan',200);
  assert.ok(plan.data.approval_required && plan.data.audience==='leads');
  await ready(page,'#apply');
  const text=await page.locator('#dialog').innerText();
  assert.ok(text.includes('acme') && text.includes('studio.wiki') && text.includes(name) &&
    !text.includes(registration.client_secret) && !text.includes(registration.client_id));
  await photo(page,'wizard-review');
  const {payload,data}=await submit(page,endpoint+'apply','#apply',202);
  assert.ok(data.pending && payload.plan_digest===plan.data.plan_digest);
  await ready(page,service+'[data-pending=true]');
  assert.equal((await state()).state,'verified');
  await admin(endpoint+'apply',{...payload,idempotency_key:randomUUID()},403);
  const approved=await lead(endpoint+'apply',{...payload,idempotency_key:randomUUID()});
  assert.equal(approved.data.state,'active');
  assert.equal(approved.data.audience,'leads');
  await sync();
  await refresh();
  await ready(page,service+'[data-state=active][data-pending=false]');

  const rp=await createClient({issuer:lab.base,ca:lab.ca,redirectUri:probe.config.redirect_uri,
    clientId:registration.client_id,clientSecret:registration.client_secret});
  const denied=await rp.start();
  const hidden=await exchange(denied.url,lab.ca,'GET',{Cookie:people.anna.client.cookie});
  assert.equal(hidden.status,403);
  assert.ok(!hidden.headers.location);
  const attempt=await rp.start();
  const authorized=await exchange(attempt.url,lab.ca,'GET',{Cookie:people.lead.client.cookie});
  assert.ok([302,303].includes(authorized.status));
  const signed=await rp.finish(attempt,authorized.headers.location);
  assert.equal((await rp.userinfo(signed.accessToken)).sub,people.lead.id);

  // Stop this fourth fixture before shutting down its HTTPS endpoint. The
  // original catalog and outage test keep their original, independent scope.
  const stop={state:'paused',expected_version:approved.data.version,audience:'leads',permissions:['article.read']};
  const {data:{plan_digest}}=await admin(endpoint+'plan',stop);
  await admin(endpoint+'apply',{...stop,plan_digest,idempotency_key:randomUUID()});
  await sync();
  for(let n=0;n<100 && (await state()).waiting;n++)await delay(100);
  assert.equal((await state()).waiting,false);
  assert.ok(probe.state.logouts.length && !probe.state.unexpected);
  await assert.rejects(rp.userinfo(signed.accessToken));
  return {created:true,roleMapped:true,foreignPeerDenied:true,retainedOnRetry:true,verified:true,
    independentApproval:true,leadAccepted:true,memberDenied:true,withdrawn:true};
}

export async function wizard(ctx,{session,photo}){
  const channel=peer(ctx.lab,'c');
  const options={installation:name,ip:'127.0.0.2',adapter_fingerprint:channel.fingerprint};
  return withProbe(ctx.lab,options,async probe=>{
    const {page,close}=await session();
    try {return await flow(ctx,page,channel,photo,probe);}
    finally {await close();}
  });
}
