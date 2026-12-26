// Real Lode CLI, gateway and PSina. Only the interactive browser step uses
// the pre-authenticated test account. Never log sign-in URLs or token files.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {existsSync,mkdtempSync,readFileSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {exchange} from './account-lab.mjs';
import {bin} from './lode-server.mjs';

const opaque = s => typeof s==='string' && /^[a-zA-Z0-9_-]{43}$/.test(s);
const loopback = url => /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/lode-sso$/.test(url);
const get = url => fetch(url,{redirect:'manual',signal:AbortSignal.timeout(15000)});

// Validate both independent PKCE hops, sending the PSina cookie only via
// site.authorize to the pinned issuer. The CLI itself redeems the final code.
export async function follow(server,address) {
  const {site,origin} = server;
  const start = new URL(address);
  assert.ok(start.origin===origin && start.pathname==='/api/v1/auth/sso/start');
  const q = start.searchParams, target = q.get('redirect_uri');
  assert.ok(loopback(target) && opaque(q.get('state')) &&
    q.get('code_challenge_method')==='S256' && opaque(q.get('code_challenge')));
  const redirect = await get(start);
  assert.equal(redirect.status,303,'Lode SSO start');
  const authorize = new URL(redirect.headers.get('location'));
  const params = authorize.searchParams;
  assert.ok(params.get('code_challenge_method')==='S256' && opaque(params.get('code_challenge')) &&
    params.get('code_challenge')!==q.get('code_challenge') && params.get('state')!==q.get('state'));
  const callback = await site.authorize(authorize);
  assert.ok(callback.startsWith(site.redirectUri+'?'));
  const reply = await exchange(callback,site.ca,'GET');
  assert.equal(reply.status,303,'Lode SSO callback');
  const final = new URL(reply.headers.location);
  assert.ok(final.origin+final.pathname===target && !final.username && !final.password && !final.hash &&
    final.searchParams.size===2 && final.searchParams.get('state')===q.get('state') &&
    opaque(final.searchParams.get('code')));
  const done = await get(final);
  assert.ok(done.status===200 && (await done.text()).includes('Signed in'));
}

export function profile(server,db,open=url=>follow(server,url)) {
  const home = mkdtempSync(join(db.root,'lode-cli-'));
  const env = Object.fromEntries(Object.entries(process.env)
    .filter(([k])=>/^(path|home|userprofile|systemroot|windir|comspec|temp|tmp|tmpdir|pathext)$/i.test(k)));
  env.LODE_CONFIG_DIR = home;

  async function command(args,expected=0) {
    const child = spawn(bin('lode'),['--json',...args],{env,cwd:home,windowsHide:true,
      stdio:['ignore','pipe','pipe'],timeout:45000});
    let stdout='',browser;
    child.stdout.setEncoding('utf8');
    child.stdout.on('data',chunk=>{stdout+=chunk;});
    const lines = createInterface({input:child.stderr,crlfDelay:Infinity});
    lines.on('line',line=>{
      if (args[0]==='login' && !browser && line.trim().startsWith(server.origin+'/')) {
        browser = open(line.trim()).then(()=>true,()=>{
          child.kill();
          return false;
        });
      }
    });
    const [exit] = await once(child,'close');
    if (args[0]==='login') assert.ok(await browser,'Lode SSO browser flow');
    assert.equal(exit,expected,'lode '+args.at(-1)+' exit status');
    let body;
    try { body=JSON.parse(stdout); } catch { throw Error('Expected exactly one Lode JSON document'); }
    assert.ok(!/"(?:password|token|access_token|id_token|code_verifier)"\s*:/i.test(stdout));
    if (expected===3) assert.equal(body.error?.code,'unauthenticated');
    return body;
  }
  function identity(body) {
    assert.equal(new URL(body.server).origin,server.origin);
    assert.equal(body.name,server.userName);
    assert.equal(body.kind,'user');
    assert.deepEqual(body.scopes,['read']);
  }
  async function login() {
    const body = await command(['login',server.origin,'--sso','--no-browser']);
    identity(body);
    assert.equal(body.sso,true);
    assert.ok(resolve(dirname(body.token_file))===resolve(home,'credentials'));
    const token = readFileSync(body.token_file,'utf8').trim();
    assert.ok(token && !JSON.stringify(body).includes(token));
    const response = await fetch(server.origin+'/api/v1/auth/whoami',{
      signal:AbortSignal.timeout(10000),redirect:'error',headers:{Authorization:'Bearer '+token},
    });
    assert.equal(response.status,200);
    const me = await response.json();
    assert.equal(me.principal.name,server.userName);
    assert.equal(me.source,'psina');
    return {file:body.token_file,token};
  }
  async function logout(session) {
    const bye = await command(['logout']);
    assert.ok(bye.removed && bye.revoked && !existsSync(session.file));
    assert.equal((await server.who(session.token)).status,401);
    await command(['whoami'],3);
  }
  return {home,login,logout,command,who:async()=>identity(await command(['whoami']))};
}

export async function testCli(servers,db) {
  const [a,b] = servers;
  assert.notEqual(a.userName,b.userName);
  assert.notEqual(a.origin,b.origin);
  const x = profile(a,db), y = profile(b,db);
  const first = await x.login();
  const second = await y.login();
  assert.ok(first.file!==second.file && first.token!==second.token);
  await x.who();
  await y.who();
  await x.command(['--server',b.origin,'whoami'],3);
  await y.command(['--server',a.origin,'whoami'],3);
  await x.logout(first);
  // A second session on the same server and the other server remain usable.
  assert.equal((await a.who(a.session.token)).status,200);
  await y.who();
  const replacement = await x.login();
  assert.ok(first.token!==replacement.token);
  await b.site.revoke(b.site.loginTarget);
  try {
    const {error} = await y.command(['whoami'],3);
    assert.equal(error.details?.reason,'reauthentication_required');
    assert.equal(error.details?.source,'psina');
    await x.who();
  } finally {
    await b.site.grant(b.site.loginTarget);
  }
  assert.equal((await b.who(second.token)).status,401);
  const stale = await y.command(['whoami'],3);
  assert.equal(stale.error.details?.reason,'reauthentication_required');
  await x.logout(replacement);
  await y.command(['logout']);
  assert.ok(!existsSync(second.file));
  console.log(JSON.stringify({T104:'cli',profiles:2,servers:2,distinctNames:true,
    sso:true,pkce:true,isolatedLogout:true,exit:3,reason:'reauthentication_required'}));
}
