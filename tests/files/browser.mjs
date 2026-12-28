import assert from 'node:assert/strict';
import {createHash,randomUUID,X509Certificate} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {chromium} from 'playwright-core';
import {png} from './fixtures.mjs';
import {withFiles} from './lab.mjs';

const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const action=name=>'[data-action="'+name+'"]';
const ready=(page,selector)=>page.locator(selector).waitFor({state:'visible'});
const count=(page,n)=>page.waitForFunction(num=>document.querySelector('#count')?.textContent===String(num),n);
let stage='setup';
const responses=[];

async function exercise(ctx){
  const {lab,people,origin}=ctx;
  const dir=join(process.env.RUNNER_TEMP,'a19','ui');
  mkdirSync(dir,{recursive:true});
  const certificate=new X509Certificate(readFileSync(join(lab.db.root,'tls','cert.pem')));
  const pin=createHash('sha256').update(certificate.publicKey.export({format:'der',type:'spki'})).digest('base64');
  const forbidden='confidential-'+randomUUID()+'.png';
  const screens=[];
  const secrets=Object.values(people).flatMap(p=>[p.seed,p.password,...p.codes]).filter(Boolean);
  function clean(text){
    assert.ok(!text.includes(forbidden) && secrets.every(value=>!text.includes(value)));
    assert.ok(!/-----BEGIN |[?&](code|state)=|__Host-|Bearer |\beyJ[\w-]+\.|access_token|id_token|client_secret/i.test(text));
  }
  let errors=0,unexpected=0,submissions=0;
  const browser=await chromium.launch({channel:'chrome',headless:true,
    args:['--ignore-certificate-errors-spki-list='+pin,'--no-proxy-server']});
  try {
    async function signIn(actor,path='/',expectDenied=false){
      const context=await browser.newContext({locale:'ru-RU',viewport:{width:1440,height:940},
        serviceWorkers:'block',acceptDownloads:true});
      context.setDefaultTimeout(18000);
      const page=await context.newPage();
      page.on('pageerror',()=>errors++);
      page.on('response',response=>{
        const url=new URL(response.url());
        if(url.origin===origin && ['/session','/files','/shares','/logout'].includes(url.pathname))
          responses.push([url.pathname,response.status()]);
      });
      page.on('request',req=>{
        if(![origin,lab.base].includes(new URL(req.url()).origin))unexpected++;
        if(req.method()==='POST' && req.url()===origin+'/shares')submissions++;
      });
      await page.goto(origin+path);
      await ready(page,'#login');
      clean(await page.content());
      await page.locator('#login').click();
      await ready(page,'#guest');
      assert.ok(new URL(page.url()).origin===lab.base);
      const code=actor.codes.shift();
      assert.ok(code);
      for(const [name,value] of Object.entries({login:actor.login,password:actor.password,code})){
        await page.locator('#access [name="'+name+'"]').fill(value);
      }
      const [auth]=await Promise.all([
        page.waitForResponse(r=>r.url()===lab.base+'/auth/login'),page.locator('#submit').click()
      ]);
      assert.equal(auth.status(),200);
      await page.waitForURL(u=>u.origin===origin && u.pathname===path);
      await ready(page,expectDenied?'#denied':'#logout');
      const [files,core]=await Promise.all([context.cookies(origin),context.cookies(lab.base)]);
      assert.ok(files.length && core.length && files.every(c=>c.httpOnly && c.secure &&
        !core.some(other=>other.value===c.value)));
      return page;
    }
    async function photo(page,file){
      assert.ok(new URL(page.url()).origin===origin);
      assert.ok(await page.evaluate(async()=>document.documentElement.scrollWidth<=innerWidth &&
        !document.cookie && !localStorage.length && !sessionStorage.length &&
        !(await caches.keys()).length && !(await indexedDB.databases()).length));
      assert.ok(!await page.locator('input:visible,iframe,object,embed').count());
      clean((await page.locator('body').innerText()).replaceAll(forbidden,''));
      const bytes=await page.screenshot({fullPage:true,animations:'disabled',caret:'hide',
        mask:[page.locator('h3')],maskColor:'#bfded7'});
      writeFileSync(join(dir,file+'.png'),bytes,{flag:'wx'});
      screens.push({file:file+'.png',sha256:sha(bytes),width:bytes.readUInt32BE(16),height:bytes.readUInt32BE(20)});
    }
    async function deny(page,path){
      clean(await page.content());
      const checks=await page.evaluate(async path=>{
        const headers={'X-PSina':'1',Accept:'application/json'};
        const response=await fetch('/session',{headers,cache:'no-store'});
        const text=await response.text();
        const results=[];
        for(const [route,method,options] of [[path,'GET',headers],[path+'/content','GET',{}],
          [path+'/content','HEAD',{}],[path+'/content','GET',{Range:'bytes=0-3'}]]){
          const r=await fetch(route,{method,headers:options,redirect:'error',cache:'no-store'});
          results.push({status:r.status,size:(await r.arrayBuffer()).byteLength,
            metadata:['etag','content-range','content-disposition'].some(k=>r.headers.has(k)) ||
              Number(r.headers.get('content-length'))>0});
        }
        return {text,status:response.status,results};
      },path);
      assert.equal(checks.status,200);
      clean(checks.text);
      assert.equal(JSON.parse(checks.text).received.length,0);
      for(const r of checks.results)assert.deepEqual(r,{status:404,size:0,metadata:false});
    }
    stage='link';
    const member=await signIn(people.admin);
    await ready(member,'#connect');
    await photo(member,'link');
    const identity=async(action,body={})=>{
      const response=await people.admin.client.post('adapter',{action,installation:ctx.installation,...body});
      assert.equal(response.status,200);
      return response.body;
    };
    const attempt=await identity('begin-link');
    await member.locator('#connect').click();
    await member.locator('#attempt').fill(attempt.id);
    await member.locator('#challenge').fill(attempt.challenge);
    await member.locator('#send').click();
    await ready(member,'#dialog .hint');
    assert.ok(!(await member.content()).includes(attempt.challenge));
    await identity('consent',{id:attempt.id,local_id:people.admin.id,accept:true});
    await member.locator('#send').click();
    await ready(member,'#received');
    assert.equal(await member.locator('#upload').isVisible(),false);
    await member.context().close();
    stage='sign-in';
    const ilya=await signIn(people.ilya);
    await ilya.locator('#received').click();
    await count(ilya,0);
    await ready(ilya,'.empty');
    const anna=await signIn(people.anna);
    stage='upload';
    await anna.locator('#upload').click();
    await anna.locator('#file').setInputFiles({name:forbidden,mimeType:'image/png',buffer:png});
    const [upload]=await Promise.all([
      anna.waitForResponse(r=>r.url()===origin+'/files' && r.request().method()==='POST'),
      anna.locator('#send').click()
    ]);
    assert.equal(upload.status(),201);
    assert.equal((await upload.json()).state,'ready');
    await ready(anna,action('share'));
    assert.ok(await anna.locator('h3').innerText()===forbidden);
    await photo(anna,'ready');
    stage='share';
    await anna.locator(action('share')).click();
    const recipient=anna.locator('#recipient');
    await recipient.selectOption(people.ilya.id);
    assert.deepEqual(await anna.locator('#hours option').evaluateAll(nodes=>nodes.map(n=>n.value)),['1','24','168']);
    assert.equal(await anna.locator('#hours').inputValue(),'24');
    await photo(anna,'confirm');
    const [post]=await Promise.all([
      anna.waitForResponse(r=>r.url()===origin+'/shares' && r.request().method()==='POST'),
      anna.locator('#send').evaluate(b=>{b.click();b.click();})
    ]);
    assert.ok(post.ok());
    const {id}=await post.json();
    assert.match(id,/^[a-f0-9-]{36}$/);
    const path='/shares/'+id;
    await ready(anna,action('revoke'));
    assert.equal(await anna.locator('.entry').count(),1);
    assert.equal(submissions,1);
    await photo(anna,'sent');
    await anna.locator(action('copy')).click();
    assert.ok(await anna.locator('#address').inputValue()===origin+path);
    await anna.keyboard.press('Escape');
    await anna.locator('#dialog').waitFor({state:'hidden'});

    stage='inbox';
    await ilya.bringToFront();
    await count(ilya,1);
    await ready(ilya,action('download'));
    assert.ok(await ilya.locator('h3').innerText()===forbidden);
    await photo(ilya,'received');
    await ilya.setViewportSize({width:360,height:800});
    await photo(ilya,'received-small');
    stage='download';
    const [download]=await Promise.all([
      ilya.waitForEvent('download'),ilya.locator(action('download')).click()
    ]);
    try {assert.equal(sha(readFileSync(await download.path())),sha(png));}
    finally {await download.delete();}
    stage='direct';
    const direct=await signIn(people.ilya,path);
    await ready(direct,action('download'));
    assert.ok(await direct.locator('h3').innerText()===forbidden);
    stage='forwarded';
    const vera=await signIn(people.vera,path,true);
    await deny(vera,path);
    await photo(vera,'forwarded');
    const closed=await vera.locator('#welcome').innerText();
    stage='revoke';
    await anna.bringToFront();
    await anna.locator(action('revoke')).click();
    await anna.locator('#send').click();
    await ready(anna,'[data-state="revoked"]');
    assert.equal(await anna.locator('.entry').count(),1);
    assert.equal(submissions,1);
    await photo(anna,'revoked');
    stage='invalidation';
    await ilya.bringToFront();
    await count(ilya,0);
    await ready(ilya,'.empty');
    await deny(ilya,path);
    await photo(ilya,'empty');
    await direct.bringToFront();
    await ready(direct,'#denied');
    assert.ok(await direct.locator('#welcome').innerText()===closed);
    await deny(direct,path);
    stage='logout';
    await anna.locator('#logout').click();
    await ready(anna,'#login');
    clean(await anna.content());
    clean(lab.logs());
    clean(ctx.logs());
    assert.equal(errors,0);
    assert.equal(unexpected,0);
    const output=JSON.stringify({test:'T196',commit:process.env.GITHUB_SHA,os:process.platform,
      node:process.version,browser:browser.version(),screens,errors,unexpected,submissions,
      accountLinked:true,inbox:[0,1,0],byteMatch:true,forwardDenied:true,revocation:true},null,2);
    clean(output);
    writeFileSync(join(dir,'report.json'),output+'\n',{flag:'wx'});
    console.log(JSON.stringify({test:'T196',screens:screens.length,submissions,errors,unexpected}));
  } finally {await browser.close();}
}

try { await withFiles(exercise); }
catch(error){
  // The driver includes full URLs, credentials and response bodies in some exceptions.
  const line=Number(/browser\.mjs:(\d+):/.exec(String(error.stack))?.[1]) || undefined;
  const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,6).map(x=>x[1]+':'+x[2]);
  console.error(JSON.stringify({test:'T196',stage,line,frames,responses:responses.slice(-8)}));
  process.exitCode=1;
}
