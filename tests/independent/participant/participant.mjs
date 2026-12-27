import {createServer} from 'node:https';
import {once} from 'node:events';
import {isDeepStrictEqual as equal} from 'node:util';
import {createClient, createProbe, validateManifest} from '@psina/extensions';
import {negotiate, verify} from '@psina/extensions/contract';
import {book, recipient} from './book.mjs';
import {sessions, requireTrue} from './login.mjs';

const profiles = ['login', 'managed', 'events', 'widget'];
const articlePath = '/activity/readme';
const cookie = (name, value) => name + '=' + value + '; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=300';

async function logoutToken(req) {
  requireTrue(req.headers['content-type']?.split(';')[0] === 'application/x-www-form-urlencoded');
  const chunks = [];
  let bytes = 0;
  for await (const chunk of req) {
    bytes += chunk.length;
    requireTrue(bytes <= 32768);
    chunks.push(chunk);
  }
  const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
  requireTrue(form.size === 1 && form.has('logout_token'));
  return form.get('logout_token');
}

async function deploy(operator, id, journal, cleanup) {
  const site = await operator.site(id);
  const {host, port, cert, key, issuer, ca, studio, secret, description} = site;
  requireTrue(site.id === id);
  cleanup.push(() => secret.fill(0));
  const manifest = validateManifest(description);
  const capabilities = id === 'intro' ? {login: 'oidc'} : {
    login: 'oidc', permissions: ['article.read'], activity: ['article.updated'], widgets: ['recent-items']
  };
  requireTrue(equal(manifest.capabilities, capabilities), 'manifest');
  const wiki = id === 'intro' ? null : book(site, journal, cleanup);
  let probe, auth, origin;
  const name = '__Host-' + id;

  async function handle(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    const send = data => res.writeHead(200, {'Content-Type': 'application/json; charset=utf-8'})
      .end(JSON.stringify(data));
    const redirect = (url, value) => res.writeHead(303, {
      Location: url, 'Set-Cookie': cookie(name, value)
    }).end();
    requireTrue(req.headersDistinct.host?.length === 1 && 'https://' + req.headers.host === origin);
    if (probe && req.url === '/.well-known/psina/probe') return probe.handle(req, res);
    requireTrue(auth);
    if (req.method === 'POST' && req.url === '/backchannel') {
      await auth.backchannel(await logoutToken(req));
      return send({});
    }
    const values = (req.headers.cookie ?? '').split(/;\s*/).filter(pair => pair.startsWith(name + '='));
    requireTrue(values.length <= 1);
    const token = values[0]?.slice(name.length + 1);
    if (req.method === 'POST' && req.url === '/logout') {
      requireTrue(req.headers.origin === origin);
      await auth.logout(token);
      res.setHeader('Set-Cookie', name + '=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0');
      return send({});
    }
    requireTrue(req.method === 'GET');
    if (req.url.startsWith('/callback?')) {
      const {session} = await auth.finish(token, origin + req.url);
      return redirect(origin + '/', session);
    }
    requireTrue(req.url === '/' || (wiki && req.url === articlePath));
    if (!token && req.url === '/') {
      const {flow, url} = await auth.begin();
      return redirect(url, flow);
    }
    const session = await auth.authenticate(token);
    const data = wiki ? await wiki.read(session, req.url === articlePath) : {signedIn: true};
    requireTrue(auth.current(session));
    return send(data);
  }
  const server = createServer({cert, key, minVersion: 'TLSv1.3', requestTimeout: 10000}, (req, res) => {
    handle(req, res).catch(() => {
      if (res.headersSent) res.destroy();
      else res.writeHead(403).end();
    });
  });
  cleanup.push(async () => {
    probe?.close();
    if (!server.listening) return;
    const done = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await done;
  });
  server.listen(port, host);
  await once(server, 'listening');
  origin = new URL('https://' + host + ':' + server.address().port).origin;
  probe = createProbe({manifest, origin, ip: host, cert, studio, installation: id,
    secret, adapterCert: site.adapterCert});
  const {clientId, clientSecret} = await operator.prepare(id, probe.target);
  probe.close();
  probe = undefined;
  secret.fill(0);
  const options = {issuer, clientId, clientSecret, ca, redirectUri: origin + '/callback'};
  auth = sessions(await createClient(options), options);
  if (wiki) await wiki.probe();
  await operator.activate(id);
  return {wiki, clientId};
}

async function expect(browser, path, status, data) {
  const reply = await browser.get(path);
  requireTrue(reply.status === status && equal(reply.data, data), 'response_' + status);
}
async function visible(browser, title) {
  const card = {id: 'readme', title};
  await expect(browser, '/', 200, [card]);
  await expect(browser, articlePath, 200, card);
}
async function hidden(browser, disabled = false) {
  if (disabled) await expect(browser, '/', 403, null);
  else await expect(browser, '/', 200, []);
  await expect(browser, articlePath, 403, null);
}

export async function run(studio) {
  const cleanup = [];
  let stage = 'contract';
  try {
    const version = verify()['catalog.json'].version;
    negotiate('1.1.0', version, ['login']);
    requireTrue(negotiate('1.1.0', version, profiles).wikiEvents);
    stage = 'intro-deploy';
    const intro = await deploy(studio, 'intro', null, cleanup);
    stage = 'intro-login';
    await expect(await studio.login('intro'), '/', 200, {signedIn: true});

    const journal = recipient(cleanup);
    stage = 'wiki-a-deploy';
    const first = await deploy(studio, 'wiki-a', journal, cleanup);
    stage = 'wiki-b-deploy';
    const second = await deploy(studio, 'wiki-b', journal, cleanup);
    requireTrue(new Set([intro.clientId, first.clientId, second.clientId]).size === 3);
    const a = first.wiki, b = second.wiki;
    stage = 'events';
    const titleA = 'Первые шаги в мастерской', titleB = 'Справочник читателя';
    const eventA = a.publish(titleA), eventB = b.publish(titleB);
    requireTrue(a.excludes(eventB) && b.excludes(eventA));
    stage = 'links';
    await a.bind(studio);
    await b.bind(studio);
    await a.sync(0);
    await b.sync(0);
    stage = 'before-grants';
    const browserA = await studio.login('wiki-a');
    const browserB = await studio.login('wiki-b');
    await hidden(browserA);
    await hidden(browserB);
    stage = 'single-grant';
    await studio.grant('wiki-a');
    await a.sync(1);
    await b.sync(0);
    await visible(browserA, titleA);
    await hidden(browserB);
    stage = 'two-grants';
    await studio.grant('wiki-b');
    await b.sync(1);
    await a.sync(1);
    await visible(browserB, titleB);
    await visible(browserA, titleA);
    stage = 'local-recheck';
    b.setReader(false);
    await hidden(browserB);
    b.setReader(true);
    await visible(browserB, titleB);

    stage = 'rotate';
    await studio.rotate();
    stage = 'fresh-login';
    await expect(await studio.login('intro'), '/', 200, {signedIn: true});
    const freshB = await studio.login('wiki-b');
    await visible(freshB, titleB);
    stage = 'pause';
    await studio.pause('wiki-a');
    await a.sync(0);
    stage = 'disable';
    await studio.disable('wiki-a');
    stage = 'isolation';
    await hidden(browserA, true);
    await b.sync(1);
    await visible(freshB, titleB);
    return {
      ok: true, installations: 3, wikiInstallations: 2, protocol: version, profiles,
      checks: {introLogin: true, distinctClients: true, noImplicitGrant: true,
        eventIsolation: true, separateTitles: true, widget: true, localRecheck: true,
        loginAfterRotation: true, disabledSessionDenied: true, survivingWiki: true},
      limits: ['test-identities', 'single-process', 'local-event-journal', 'one-article-per-site']
    };
  } catch {
    throw Error('participant_' + stage);
  } finally {
    let failed = false;
    while (cleanup.length) {
      try { await cleanup.pop()(); }
      catch { failed = true; }
    }
    if (failed) throw Error('participant_cleanup');
  }
}
