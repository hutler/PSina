// Real, independent Chromium processes. No personal profiles or externally hosted assets.
import assert from 'node:assert/strict';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { totp, withAccounts } from './account-lab.mjs';

const channels = ['chrome', process.platform === 'win32' ? 'msedge' : 'chrome'];
let stage = 'starting isolated account lab';

async function run({db, base, bootstrap}) {
  const cert = new X509Certificate(readFileSync(join(db.root, 'tls', 'cert.pem')));
  const spki = createHash('sha256')
    .update(cert.publicKey.export({format:'der', type:'spki'})).digest('base64');
  const browsers = [];
  const studio = 'browser-lab', login = 'owner';
  const password = randomBytes(24).toString('base64url');
  const pages = [];
  let pageErrors = 0;
  try {
    for (const [index, channel] of channels.entries()) {
      stage = 'launching ' + channel;
      // Trust the disposable leaf key only in these temporary processes.
      const browser = await chromium.launch({channel, headless:true,
        args:['--ignore-certificate-errors-spki-list=' + spki]});
      browsers.push(browser);
      const context = await browser.newContext({
        viewport:{width:index ? 390 : 1440, height:900}, serviceWorkers:'block'
      });
      await context.route('**/*', route =>
        new URL(route.request().url()).origin === base ? route.continue() : route.abort());
      const page = await context.newPage();
      pages.push(page);
      page.on('pageerror', () => pageErrors++);
      page.on('dialog', dialog => dialog.type() === 'confirm' ? dialog.accept() : dialog.dismiss());
      stage = 'opening /account in ' + channel;
      const response = await page.goto(base + '/account');
      assert.equal(response.status(), 200);
      await page.locator('#guest').waitFor();
    }

    async function click(page, button, action, expected = 200) {
      stage = action + ' via ' + button;
      const [response] = await Promise.all([
        page.waitForResponse(r => r.url() === base + '/auth/' + action && r.request().method() === 'POST'),
        page.locator(button).click()
      ]);
      if (response.status() !== expected) throw new Error('Unexpected HTTP status');
      assert.equal(response.headers()['cache-control'], 'no-store');
      // The form can still be applying this response, or refreshing the session list.
      await page.locator('main[aria-busy]').waitFor({state:'detached'});
    }
    const fill = (page, field, value) => page.locator('#access [name=' + field + ']').fill(value);
    const [main, second] = pages;
    stage = 'activating console invitation';
    await main.locator('#tab-activate').click();
    await fill(main, 'studio', studio);
    await fill(main, 'login', login);
    await fill(main, 'token', bootstrap(studio, login));
    await fill(main, 'password', password);
    await click(main, '#submit', 'setup');
    await main.locator('#seed').waitFor();
    const seed = (await main.locator('#seed').innerText()).replace(/\s/g, '');
    await fill(main, 'code', totp(seed));
    await click(main, '#submit', 'activate');
    await main.locator('#secrets').waitFor();
    const codes = await main.locator('#secrets [data-code]').allTextContents();
    assert.ok(codes.length === 10 && new Set(codes).size === 10);
    await main.locator('#done').click();

    async function signIn(page, code, expected = 200) {
      stage = 'entering second factor';
      await page.locator('#tab-login').click();
      await fill(page, 'login', login);
      await fill(page, 'password', password);
      await fill(page, 'code', code);
      await click(page, '#submit', 'login', expected);
      if (expected !== 200) return;
      await page.locator('#account').waitFor();
      await page.locator('#devices li').first().waitFor();
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
      const session = (await page.context().cookies(base)).filter(c => c.name === '__Host-psina');
      assert.equal(session.length, 1);
      const [cookie] = session;
      assert.ok(cookie.httpOnly && cookie.secure && cookie.sameSite === 'Strict' &&
        cookie.path === '/' && cookie.domain === '127.0.0.1' && cookie.value);
      return cookie.value;
    }

    const a = await signIn(main, totp(seed, 1));
    const b = await signIn(second, codes[0].trim());
    assert.ok(a !== b);
    await click(main, '#refresh', 'sessions');
    await main.locator('#devices [data-revoke]').waitFor();
    assert.equal(await main.locator('#devices li').count(), 2);
    await click(main, '#devices [data-revoke]', 'revoke');
    await main.locator('#devices [data-revoke]').waitFor({state:'detached'});
    await click(second, '#refresh', 'sessions', 403);
    await second.locator('#guest').waitFor();
    await signIn(second, codes[0].trim(), 403);
    await second.locator('#guest').waitFor();
    await click(main, '#refresh', 'sessions');
    assert.equal(await main.locator('#devices li').count(), 1);
    await click(main, '#logout', 'logout');
    await main.locator('#guest').waitFor();
    assert.ok(!(await main.context().cookies(base)).some(c => c.name === '__Host-psina'));
    assert.equal(pageErrors, 0);
    return { browsers:browsers.map((b,i) => ({channel:channels[i], version:b.version()})),
      independentProfiles:true, cookiePolicy:true, revokedOne:true, backupReplayDenied:true, logout:true };
  } finally {
    await Promise.all(browsers.map(browser => browser.close()));
  }
}

// Playwright exceptions can include locator contents and filled values.
try {
  console.log(JSON.stringify(await withAccounts(run)));
} catch {
  console.error('Browser account check failed at ' + stage);
  process.exitCode = 1;
}
