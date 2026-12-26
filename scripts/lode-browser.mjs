// Real Chrome handoff from the Lode client to the PSina account page and
// back to the CLI loopback listener. A second login reuses only the browser.
import {chromium} from 'playwright-core';
import {X509Certificate,createHash} from 'node:crypto';
import {join} from 'node:path';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {profile} from './lode-cli.mjs';

export async function testBrowser(server,db,artist) {
  const cert=new X509Certificate(readFileSync(join(db.root,'tls','cert.pem')));
  const spki=createHash('sha256').update(cert.publicKey.export({format:'der',type:'spki'})).digest('base64');
  const browser=await chromium.launch({channel:'chrome',headless:true,
    args:['--ignore-certificate-errors-spki-list='+spki,'--no-proxy-server']});
  let logins=0,returns=0;
  try {
    const page=await browser.newPage({serviceWorkers:'block'});
    page.setDefaultTimeout(15000);
    page.on('request',req=>{
      const u=new URL(req.url());
      if (u.origin===server.site.issuer && u.pathname==='/auth/login') logins++;
      if (u.origin+u.pathname===server.site.redirectUri) returns++;
    });
    async function open(url) {
      const start=new URL(url);
      assert.ok(start.origin===server.origin && start.pathname==='/api/v1/auth/sso/start');
      const target=start.searchParams.get('redirect_uri');
      assert.ok(/^http:\/\/127\.0\.0\.1:\d+\/lode-sso$/.test(target));
      await page.goto(url,{waitUntil:'commit'});
      if(!logins) {
        await page.locator('#guest').waitFor();
        assert.equal(new URL(page.url()).origin,server.site.issuer);
        for(const [k,v] of Object.entries({login:artist.login,password:artist.password,code:artist.codes[0]})) {
          await page.locator('#access [name='+k+']').fill(v);
        }
        await page.locator('#submit').click();
      }
      await page.waitForURL(u=>u.origin+u.pathname===target);
      assert.equal(await page.locator('h1').innerText(),'Signed in');
    }
    const p=profile(server,db,open);
    for(let i=0;i<2;i++) {
      const session=await p.login();
      await p.who();
      await p.logout(session);
    }
    assert.equal(logins,1);
    assert.equal(returns,2);
    console.log(JSON.stringify({T104:'browser',chrome:browser.version(),logins,returns}));
  } finally {await browser.close();}
}
