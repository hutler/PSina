import assert from 'node:assert/strict';
import {createHash,X509Certificate} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {chromium} from 'playwright-core';

export const apiPath='/api/v1/workspace';
export const card=id=>'#cards [data-installation="'+id+'"]';
export const action=(id,name)=>'[data-installation="'+id+'"] [data-action="'+name+'"]';
export const ready=(page,selector)=>page.locator(selector).waitFor({state:'visible'});
export const gone=(page,selector)=>page.locator(selector).waitFor({state:'hidden'});

export async function inspectStorage(page){
  const clean=await page.evaluate(async()=>!localStorage.length && !sessionStorage.length &&
    !(await caches.keys()).length && !(await indexedDB.databases()).length && document.cookie==='');
  assert.ok(clean,'Persistent state or script-readable cookie');
}

export async function withBrowser(ctx,fn){
  const {lab,portal,people,first,second,north}=ctx;
  const dir=join(process.env.RUNNER_TEMP,'a18');
  mkdirSync(dir,{recursive:true});
  const cert=new X509Certificate(readFileSync(join(lab.db.root,'tls','cert.pem')));
  const sha=x=>createHash('sha256').update(x);
  const pin=sha(cert.publicKey.export({format:'der',type:'spki'})).digest('base64');
  const allowed=new Set([lab.base,portal.origin,first.origin,second.origin,north.origin]);
  const sensitive=[portal.secret,first.clientSecret,second.clientSecret,north.clientSecret,
    ...Object.values(people).flatMap(a=>[a.seed,a.password,...a.codes])];
  const safe=text=>!sensitive.some(v=>text.includes(v)) &&
    !/Bearer |-----BEGIN |[?&](code|state)=|__Host-|\beyJ[\w-]+\.|access_token|id_token|client_secret/i.test(text);
  const browser=await chromium.launch({channel:'chrome',headless:true,
    args:['--ignore-certificate-errors-spki-list='+pin,'--no-proxy-server','--host-resolver-rules=MAP localhost 127.0.0.1']});
  const screens=[];
  let errors=0,unexpected=0;
  try {
    async function session(){
      const context=await browser.newContext({viewport:{width:1440,height:940},locale:'ru-RU',serviceWorkers:'block'});
      context.setDefaultTimeout(18000);
      context.on('page',p=>{
        p.on('pageerror',()=>errors++);
        p.on('dialog',d=>d.dismiss());
      });
      context.on('request',req=>{
        if(!allowed.has(new URL(req.url()).origin))unexpected++;
      });
      const page=await context.newPage();
      return {page,context,close:()=>context.close()};
    }
    async function photo(page,file){
      assert.equal(new URL(page.url()).origin,portal.origin);
      assert.ok(safe(await page.locator('body').innerText()));
      assert.ok(!await page.locator('input:visible,iframe,object,embed').count());
      await inspectStorage(page);
      const addresses=page.locator('dd,small').filter({hasText:/https:\/\//i});
      const options={animations:'disabled',caret:'hide',mask:[addresses]};
      const bytes=await page.locator('#dialog').isVisible()
        ?await page.locator('#dialog').screenshot(options)
        :await page.screenshot({fullPage:true,...options});
      writeFileSync(join(dir,file+'.png'),bytes,{flag:'wx'});
      screens.push({file:file+'.png',sha256:sha(bytes).digest('hex'),width:bytes.readUInt32BE(16),
        height:bytes.readUInt32BE(20)});
    }
    const report=await fn({session,photo});
    assert.equal(errors,0,'Browser errors');
    assert.equal(unexpected,0,'Unexpected origin');
    assert.ok(safe(lab.logs()));
    const output=JSON.stringify({test:'T186',A18:true,commit:process.env.GITHUB_SHA,os:process.platform,
      node:process.version,browser:browser.version(),binarySha256:sha(readFileSync(lab.service)).digest('hex'),
      errors,unexpected,screens,...report},null,2);
    assert.ok(safe(output) && !/https?:|password|credential|cookie|secret|csrf|private_key|token/i.test(output));
    writeFileSync(join(dir,'report.json'),output+'\n',{flag:'wx'});
    console.log(JSON.stringify({test:'T186',A18:true,screens:screens.length,errors,unexpected}));
  } finally {await browser.close();}
}

export async function readWorkspace(page){
  return page.evaluate(async endpoint=>{
    const response=await fetch(endpoint,{headers:{'X-PSina':'1'}});
    if(!response.ok || response.headers.get('cache-control')?.includes('no-store')!==true)throw Error('catalog');
    const {data}=await response.json();
    return data;
  },apiPath);
}

export async function signIn(ctx,page,actor){
  const {lab,portal}=ctx;
  await page.goto(portal.origin+'/');
  await ready(page,'#login');
  await page.locator('#login').click();
  await ready(page,'#guest');
  assert.equal(new URL(page.url()).origin,lab.base);
  const code=actor.codes.shift();
  assert.ok(code);
  for(const [name,value] of Object.entries({login:actor.login,password:actor.password,code})){
    await page.locator('#access [name="'+name+'"]').fill(value);
  }
  const [auth]=await Promise.all([
    page.waitForResponse(r=>r.url()===lab.base+'/auth/login'),page.locator('#submit').click()
  ]);
  assert.equal(auth.status(),200);
  await page.waitForURL(u=>u.origin===portal.origin && u.pathname==='/');
  await ready(page,'#logout');
  const data=await readWorkspace(page);
  assert.equal(data.person.id,actor.id);
  const core=(await page.context().cookies(lab.base)).find(x=>x.name==='__Host-psina');
  const jar=await page.context().cookies(portal.origin);
  assert.ok(core?.httpOnly && core.secure && jar.length && jar.every(x=>
    x.httpOnly && x.secure && x.domain==='localhost' && x.name!==core.name && x.value!==core.value));
  await inspectStorage(page);
  return data;
}

export async function switchProject(page,project){
  const selector=page.locator('#project');
  await selector.selectOption(project);
  await ready(page,project==='north'?card('north-chat'):card('wiki-two'));
  assert.equal((await readWorkspace(page)).project,project);
}

export async function signOut(ctx,page){
  const [out]=await Promise.all([page.waitForResponse(r=>r.url()===ctx.portal.origin+'/logout'),
    page.locator('#logout').click()]);
  assert.ok(out.ok());
  await ready(page,'#login');
  await gone(page,'#cards');
  await inspectStorage(page);
  // The issuer's session remains until the user signs out of the account.
  await page.goto(ctx.lab.base+'/account');
  await ready(page,'#logout');
  const [res]=await Promise.all([page.waitForResponse(r=>r.url()===ctx.lab.base+'/auth/logout'),
    page.locator('#logout').click()]);
  assert.equal(res.status(),200);
  await ready(page,'#guest');
}

export async function keyboard(page,photo,width,zoom=1){
  await page.setViewportSize({width,height:970});
  await page.evaluate(factor=>{document.documentElement.style.zoom=String(factor);},zoom);
  await ready(page,'#customize');
  const geometry=async()=>page.evaluate(()=>{
    const root=document.documentElement;
    return root.scrollWidth<=root.clientWidth+1 &&
      [...document.querySelectorAll('button,a[href],select,input')].filter(el=>el.getClientRects().length)
        .every(el=>el.innerText?.trim() || el.getAttribute('aria-label') || el.getAttribute('aria-labelledby') ||
          el.labels?.length || el.title);
  });
  assert.ok(await geometry(),'Missing label or horizontal overflow');
  async function tabTo(selector){
    for(let i=0;i<36;i++){
      await page.keyboard.press('Tab');
      if(await page.locator(selector+':focus').count()){
        assert.ok(await page.locator(selector).evaluate(el=>{
          const s=getComputedStyle(el);
          return el.matches(':focus-visible') && (s.outlineStyle!=='none' && parseFloat(s.outlineWidth)>0 ||
            s.boxShadow!=='none');
        }),'Missing keyboard focus');
        return;
      }
    }
    throw Error('unreachable_control');
  }
  await tabTo('#customize');
  await photo(page,'keyboard-'+width+'-'+zoom+'x');
  await page.keyboard.press('Enter');
  await ready(page,'#dialog');
  assert.ok(await geometry(),'Dialog overflow or missing label');
  await tabTo('#close');
  await page.keyboard.press('Escape');
  await gone(page,'#dialog');
  assert.equal(await page.locator('#customize:focus').count(),1);
  await page.evaluate(()=>{document.documentElement.style.zoom='';});
}
