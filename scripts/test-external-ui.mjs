// A04. Exercise visible actions in isolated browser profiles against both real HTTPS issuers.
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { withExternal } from './external-setup.mjs';

let stage = 'starting external account lab';
async function run({db, base, person, owner, alpha, beta, command}) {
  const cert = new X509Certificate(readFileSync(join(db.root, 'tls', 'cert.pem')));
  const spki = createHash('sha256').update(cert.publicKey.export({format:'der', type:'spki'})).digest('base64');
  const providers = [alpha, beta];
  const allowed = [base, ...providers.map(p => p.config.issuer)];
  const secrets = providers.map(p => readFileSync(p.config.secret_file, 'utf8'));
  const subject = 'Case-Example';
  const email = 'first@example.test';
  for (const p of providers) p.setUser({sub:subject, email, mfa:true});
  const channel = process.argv.includes('--edge') ? 'msedge' : 'chrome';
  stage = 'launching ' + channel;
  const browser = await chromium.launch({channel, headless:true,
    args:['--ignore-certificate-errors-spki-list=' + spki, '--no-proxy-server']});
  let errors = 0, localSignIns = 0, callbacks = 0;
  try {
    async function openGuest() {
      const context = await browser.newContext({serviceWorkers:'block'});
      await context.route('**/*', route =>
        allowed.includes(new URL(route.request().url()).origin) ? route.continue() : route.abort());
      context.on('request', request => {
        const url = new URL(request.url());
        if (url.origin === base && url.pathname === '/auth/login') localSignIns++;
        if (!allowed.includes(url.origin) || providers.some(p => p.config.token_endpoint === url.origin + url.pathname) ||
            secrets.some(value => url.href.includes(value) || request.postData()?.includes(value)) ||
            ['client_secret','access_token','id_token','code_verifier'].some(k => url.searchParams.has(k))) errors++;
      });
      const page = await context.newPage();
      page.setDefaultTimeout(15000);
      page.on('pageerror', () => errors++);
      await page.goto(base + '/account');
      await page.locator('#guest').waitFor();
      return page;
    }
    const session = async page => (await page.context().cookies(base)).find(c => c.name === '__Host-psina');
    const idle = page => page.locator('main[aria-busy]').waitFor({state:'detached'});
    const identity = async (page, account = person) => {
      await page.locator('#identity').waitFor();
      await idle(page);
      assert.equal(await page.locator('#identity').innerText(), account.login);
      assert.equal(new URL(page.url()).origin, base);
      const cookie = await session(page);
      assert.ok(cookie?.secure && cookie.httpOnly && cookie.sameSite === 'Strict' && cookie.value);
      return cookie.value;
    };
    async function visit(page, action, {config}) {
      stage = action + ' via ' + config.id;
      const callback = base + '/external/callback/' + config.id;
      const [authorization, response] = await Promise.all([
        page.waitForRequest(req => req.url().startsWith(config.authorization_endpoint + '?')),
        page.waitForRequest(req => req.url().startsWith(callback + '?')),
        page.locator('[data-' + action + '="' + config.id + '"]').click()
      ]);
      const query = new URL(authorization.url()).searchParams;
      const result = new URL(response.url()).searchParams;
      assert.ok(query.get('client_id') === config.client_id && query.get('redirect_uri') === callback);
      assert.ok(query.get('nonce') && query.get('code_challenge_method') === 'S256' && query.get('code_challenge'));
      assert.ok(result.get('iss') === config.issuer && result.get('code') &&
        result.get('state') && result.get('state') === query.get('state'));
      callbacks++;
    }
    async function signIn(page, account) {
      await page.locator('#tab-login').click();
      const fields = {login:account.login, password:account.password, code:account.codes[0]};
      for (const [name, value] of Object.entries(fields)) {
        await page.locator('#access [name=' + name + ']').fill(value);
      }
      await page.locator('#submit').click();
      return identity(page, account);
    }
    const page = await openGuest();
    stage = 'local sign-in';
    const sessions = new Set([await signIn(page, person)]);
    assert.ok(await page.locator('#external-approve').isHidden());
    async function link(provider, consent) {
      const {id, issuer} = provider.config;
      const links = async () => (await db.migrator.query(
        'SELECT subject FROM psina.external_links WHERE principal_id=$1 AND id=$2 AND issuer=$3',
        [person.id, id, issuer])).rows;
      await visit(page, 'link', provider);
      stage = 'review ' + id;
      await page.locator('#external-review').waitFor();
      for (const [field, expected] of [['login',person.login],['issuer',issuer],['subject',subject]]) {
        assert.equal(await page.locator('#external-' + field).innerText(), expected);
      }
      assert.equal((await links()).length, 0, 'No link before confirmation');
      stage = (consent ? 'confirm ' : 'cancel ') + id;
      await page.locator(consent ? '#external-confirm' : '#external-cancel').click();
      await page.locator('#external-review').waitFor({state:'hidden'});
      await identity(page);
      const next = consent ? 'unlink' : 'link';
      await page.locator('[data-' + next + '="' + id + '"]').waitFor();
      assert.deepEqual(await links(), consent ? [{subject}] : []);
      const pending = await db.migrator.query(
        "SELECT 1 FROM psina.external_attempts WHERE provider=$1 AND subject=$2 AND purpose='link' AND phase='review'",
        [id, subject]);
      assert.equal(pending.rowCount, 0, 'Review is no longer actionable');
    }
    await link(alpha, false);
    const fresh = await openGuest();
    await visit(fresh, 'login', alpha);
    stage = 'cancelled link does not grant access';
    await fresh.locator('#status.error').waitFor();
    await fresh.locator('#guest').waitFor();
    assert.ok(!(await session(fresh)));
    await fresh.context().close();

    for (const provider of providers) await link(provider, true);
    alpha.setUser({sub:subject, email:'renamed@example.test', mfa:true});
    for (const provider of providers) {
      stage = 'local sign-out';
      await page.locator('#logout').click();
      await page.locator('#guest').waitFor();
      await idle(page);
      assert.ok(!(await session(page)));
      await visit(page, 'login', provider);
      stage = 'same account through ' + provider.config.id;
      sessions.add(await identity(page));
    }
    stage = 'browser evidence';
    assert.equal(sessions.size, 3);
    assert.equal(callbacks, 6);
    assert.equal(localSignIns, 1);
    stage = 'owner approval';
    const admin = await openGuest();
    await signIn(admin, owner);
    const args = ['policy', '*', 'mfa', 'local,alpha,beta'];
    const apply = () => command('external', ...args);
    for (const allow of [false, true]) {
      stage = allow ? 'issue owner approval' : 'cancel owner approval';
      await admin.locator('#external-approve [name=args]').fill(args.join(' '));
      await Promise.all([
        admin.waitForEvent('dialog').then(async prompt => {
          const matches = prompt.type() === 'confirm' && prompt.message().includes(args.join(' '));
          if (matches && allow) await prompt.accept();
          else await prompt.dismiss();
          assert.ok(matches);
        }),
        admin.locator('#external-approve button').click()
      ]);
      await idle(admin);
      if (allow) assert.equal(apply().applied, true);
      assert.throws(apply, 'Cancelled or consumed approval cannot authorize the command');
    }
    assert.equal(localSignIns, 2);
    assert.equal(errors, 0);
    return {channel, browser:browser.version(), providers:2, callbacks, localSignIns, ownerApprovalOnce:true,
      cancelledLinkDenied:true, explicitConsent:true, emailChange:true, distinctSessions:sessions.size};
  } finally { await browser.close(); }
}

try {
  console.log(JSON.stringify(await withExternal(run)));
} catch {
  // Browser errors can contain the address of a callback or an entered credential.
  console.error('External browser check failed at ' + stage);
  process.exitCode = 1;
}
