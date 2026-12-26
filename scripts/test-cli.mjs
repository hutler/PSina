// Real CLI child processes, a temporary HTTPS server and a clean browser.
// Keep the browser handoff URL, session, password and recovery code private.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { copyFileSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { withAccounts } from './account-lab.mjs';
import { enroll } from './external-setup.mjs';

let stage = 'lab';
await withAccounts(async lab => {
  const {base,db,command,service} = lab;
  const owner = await enroll(lab,null,'owner');
  const {client_id} = command('oidc-client','cli','http://127.0.0.1/callback');
  const profile = join(db.root,'CLI account.json');
  const other = join(db.root,'second.json');
  const session = profile + '.session';
  const handoff = join(db.root,'browser.url');
  const settings = {issuer:base,client_id,ca_file:join(db.root,'tls','ca.pem')};
  const save = (path, values) => writeFileSync(path,JSON.stringify(values),{mode:0o600});
  save(profile,settings);
  const logs = [];
  function parse({status,stdout,stderr},expected,state) {
    logs.push(stdout,stderr);
    const value = JSON.parse(stdout);
    assert.equal(status,expected);
    assert.equal(value.state,state);
    assert.equal(value.schema_version,1);
    assert.equal(typeof value.reason,'string');
    assert.match(value.request_id,/^[0-9a-f-]{36}$/);
    assert.ok(value.data && typeof value.data === 'object');
    assert.ok(!/password|Bearer |access_token|id_token|code_verifier|[?&]state=/i.test(stdout + stderr));
    return value;
  }
  const run = (args,code,state,input) => parse(spawnSync(service,args,{
    windowsHide:true,encoding:'utf8',timeout:20000,input
  }),code,state);
  const args = (cmd, file = profile, ...rest) => [cmd,'--profile',file,...rest];
  stage = 'profile selection';
  run(['whoami'],2,'invalid');
  run(args('whoami','relative.json'),2,'invalid');
  run(args('whoami'),3,'unauthenticated');
  run(args('status',profile,'request','../people'),2,'invalid');
  run(args('list',profile,'requests','0','0'),2,'invalid');
  assert.equal(run(args('doctor'),0,'ok').data.ready,true);
  save(other,{...settings,issuer:base.replace('https:','http:')});
  run(args('doctor',other),2,'invalid');
  save(other,{...settings,issuer:'https://127.0.0.1:1'});
  run(args('doctor',other),6,'unavailable');
  stage = 'launch';
  const cert = new X509Certificate(readFileSync(join(db.root,'tls','cert.pem')));
  const spki = createHash('sha256').update(cert.publicKey.export({format:'der',type:'spki'})).digest('base64');
  const browser = await chromium.launch({channel:'chrome',headless:true,
    args:['--ignore-certificate-errors-spki-list=' + spki,'--no-proxy-server']});
  function signIn(file, ...options) {
    const child = spawn(service,args('login',file,...options,'--browser-file',handoff),{
      windowsHide:true,stdio:['ignore','pipe','pipe']
    });
    let stdout = '', stderr = '';
    const ready = Promise.withResolvers();
    child.stdout.setEncoding('utf8').on('data',s => stdout += s);
    child.stderr.setEncoding('utf8').on('data',s => {
      stderr += s;
      if (stderr.includes('psina: open_browser')) ready.resolve(true);
    });
    const result = new Promise(resolve => child.once('close',status => {
      ready.resolve(false);
      resolve({status,stdout,stderr});
    }));
    const timer = setTimeout(() => child.kill(),40000);
    return {ready:ready.promise, result, close:async () => {
      clearTimeout(timer);
      if (child.exitCode === null) child.kill();
      await result;
    }};
  }
  const first = signIn(profile,'--fresh');
  try {
    stage = 'loopback listener';
    assert.ok(await first.ready);
    const launch = new URL(readFileSync(handoff,'utf8'));
    assert.equal(launch.origin,base);
    assert.equal(launch.pathname,'/oidc/authorize');
    const params = launch.searchParams;
    assert.equal(params.get('code_challenge_method'),'S256');
    assert.equal(params.get('response_type'),'code');
    assert.equal(params.get('client_id'),client_id);
    assert.equal(params.get('prompt'),'login');
    let callback = params.get('redirect_uri');
    assert.match(callback,/^http:\/\/127\.0\.0\.1:\d+\/callback$/);
    if (process.platform !== 'win32') assert.equal(statSync(handoff).mode & 0o077,0);
    for (const [k,v] of [['state','wrong'],['iss','wrong']]) {
      const bad = new URL(callback);
      bad.searchParams.set('state',params.get('state'));
      bad.searchParams.set('iss',base);
      bad.searchParams.set('code',params.get('nonce'));
      bad.searchParams.set(k,v);
      const res = await fetch(bad);
      assert.equal(res.status,400);
      await res.text();
    }
    const page = await browser.newPage({serviceWorkers:'block'});
    page.setDefaultTimeout(12000);
    await page.route('**/*',route => {
      const url = new URL(route.request().url());
      return url.origin === base || url.origin + url.pathname === callback
        ? route.continue() : route.abort();
    });
    stage = 'browser authentication';
    await page.goto(launch.href,{waitUntil:'commit'});
    stage = 'login form';
    const fill = (name,value) => page.locator('#access [name=' + name + ']').fill(value);
    await fill('login',owner.login);
    await fill('password',owner.password);
    await fill('code',owner.codes[0]);
    stage = 'login submit';
    const [loginResult] = await Promise.all([
      page.waitForResponse(r => r.url() === base+'/auth/login'),
      page.locator('#submit').click()
    ]);
    assert.equal(loginResult.status(),200);
    stage = 'loopback callback';
    await page.waitForURL(u => u.origin + u.pathname === callback);
    stage = 'token validation';
    const signedIn = parse(await first.result,0,'ok');
    const code = new URL(page.url()).searchParams.get('code');
    assert.equal(signedIn.data.id,owner.id);
    assert.ok(!existsSync(handoff));
    if (process.platform !== 'win32') assert.equal(statSync(session).mode & 0o077,0);
    stage = 'API and isolation';
    const me = run(args('whoami'),0,'ok').data;
    assert.equal(me.id,owner.id);
    assert.equal(me.owner,true);
    run(args('list',profile,'people','1','0'),0,'ok');
    run(args('apply'),2,'invalid','not-json');
    run(args('plan'),2,'invalid',JSON.stringify({password:owner.password}));
    run(['whoami'],2,'invalid');
    stage = 'ordinary native clients cannot sign in to the API';
    const ordinary = command('oidc-client','native','http://127.0.0.1/callback');
    save(other,{...settings,...ordinary});
    const second = signIn(other);
    try {
      assert.ok(await second.ready);
      const url = new URL(readFileSync(handoff,'utf8'));
      callback = url.searchParams.get('redirect_uri');
      assert.equal(url.origin,base);
      assert.match(callback,/^http:\/\/127\.0\.0\.1:\d+\/callback$/);
      await page.goto(url.href,{waitUntil:'commit'});
      await page.waitForURL(u => u.origin + u.pathname === callback);
      parse(await second.result,3,'unauthenticated');
      assert.ok(!existsSync(other + '.session'));
    } finally { await second.close(); }
    stage = 'profile binding and client deactivation';
    save(other,settings);
    copyFileSync(session,other+'.session');
    run(args('whoami',other),3,'unauthenticated');
    save(profile,{...settings,client_id:params.get('nonce')});
    run(args('whoami'),3,'unauthenticated');
    save(profile,settings);
    assert.equal(run(args('whoami'),0,'ok').data.id,owner.id);
    command('oidc-client','disable',client_id);
    run(args('whoami'),3,'unauthenticated');
    stage = 'output redaction';
    const data = [...logs,lab.logs()].join('\n');
    for (const secret of [owner.password,owner.codes[0],JSON.parse(readFileSync(session)).token,
      params.get('state'),params.get('nonce'),code,new URL(page.url()).searchParams.get('code')]) {
      assert.ok(secret && !data.includes(secret));
    }
    console.log(JSON.stringify({cli:true,profileIsolation:true,login:'PKCE S256',whoami:true,
      doctor:true,nativeClientRejected:true,revokedClientRejected:true,redacted:true}));
  } finally {
    await first.close();
    await browser.close();
  }
},{oidc:true}).catch(() => { throw new Error('CLI lab failed at ' + stage); });
