// PSina-968 and PSina-lb0: extend the pinned M10 joint fixture in memory.
// LAN uses the prebuilt seed test and the joint browser instead of a separate local browser.
import assert from 'node:assert/strict'
import {registerHooks} from 'node:module'
import {readFileSync,writeFileSync,existsSync,mkdirSync} from 'node:fs'
import {resolve,join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {createHash,X509Certificate} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import {platform,release} from 'node:os'
import {start as kbStart} from './six-sharilla.mjs'
import {lan,manual,reviseJoint,reviseSite,operator,portal,networkBrowser} from '../lan/network.mjs'
if(lan)Object.assign(globalThis,{sixNetwork:lan,operator:async(context,...args)=>{labRoot=context.db.root;return operator(context,...args)},portal,networkBrowser})
const env=process.env
const root=resolve(import.meta.dirname,'..')
const sm=resolve(env.SMELTER_ROOT)
const entry=join(sm,'tests/m10-site.mjs')
const joint=join(sm,'tests/m10-joint.mjs')
const hash=bytes=>createHash('sha256').update(bytes).digest('hex')
const fileHash=p=>hash(readFileSync(p))
const scriptHash=p=>hash(readFileSync(p,'utf8').replaceAll('\r\n','\n'))
const git=(cwd,...args)=>execFileSync('git',args,{cwd,encoding:'utf8',windowsHide:true}).trim()
const exe=process.platform==='win32'?'.exe':''
const versions=lan?JSON.parse(readFileSync(join(root,'lan/versions.json'))):{
  PSina:'ccb3e6372ab0e0a936139588649ee8385984e5bf',
  POTaskUHA:'b1d9816a308b8e10dc3eb63a05f42bf0bd8a561d',
  adapter:'45b39e5a1a807c52473dcf004ff3ce23a34bb7ac',
  Smelter:'c35dc4a7b517107b8f344bbbe5ad4204e6b2e799',
  Shnir:'dc815ba8eaefd327f9bc2a848ccef600636e7abe',
  Lode:exe?'b14c5d990857c3f81bc3da322b414cb9595bfebd':'f9e07d24a84d315b7ebf0764eb3251c6c48a9d75',
  SHARillA:exe?'e906c0f04cd447f418b6b8a2e899a880b5e7f163':'f5f60fb85ffadc71f1c8005f95ac02e3625742d1'
}
git(root,'diff','--exit-code',versions.PSina,'--','src','migrations','Cargo.lock','Cargo.toml','build.rs')
git(root,'diff','--exit-code',versions.adapter,'--','adapters/potask/bridge.mjs')
assert.equal(scriptHash(entry),'f0f0977cdd550cd8571bbac2f86dfc0dce6f8465a7188e3875708eff3c016956')
assert.equal(scriptHash(joint),'263e0b891deda5f4e2719b4606dc3627d5f845b36f7e7dac008acddd86c77174')
const binaries={PSina:join(root,'target/debug/psina'+exe),POTaskUHA:join(env.POTASK_ROOT,'target/debug/potask'+exe),
  ...(exe?{SHARillA_zip:env.SHARILLA_ZIP}:{SHARillA:env.SHARILLA_BINARY}),Smelter:join(sm,'target/debug/smelter'+exe),
  Lode:join(env.LODE_BIN,'loded'+exe),LodeCLI:join(env.LODE_BIN,'lode'+exe),
  Shnir:join(env.SHNIR_ROOT,'target/debug/shnir'+exe)}
const sha256=Object.fromEntries(Object.entries(binaries).map(([name,path])=>[name,fileHash(path)]))
if(lan){
  assert(readFileSync(join(root,'../revisions.txt'),'utf8').includes('potask '+versions.POTaskUHA+'\n'))
}else{
assert.equal(git(env.POTASK_ROOT,'rev-parse','HEAD'),versions.POTaskUHA)
if(exe)assert.equal(sha256.POTaskUHA,'08b31ac3713cd6af310c641df7850fe5c9454c6440353810d9eb1941747a5de1')
git(env.POTASK_ROOT,'diff','--exit-code',versions.POTaskUHA,'--','scripts/psina-serve.mjs','tests/psina-fixture.mjs','scripts/psina-web.mjs')
}
const globalExit=env.SIX_EXIT==="global"
const result={fixture:git(root,'rev-parse','HEAD'),scenario:manual?'pilot':globalExit?"global-logout":"outage",...(lan?{server:lan.ip,origins:lan.origins,externalBrowser:env.SIX_CI_NS==='1'&&!manual}:{}),started:new Date().toISOString(),os:platform()+' '+release(),node:process.version,versions,sha256,steps:[]}
const mark=(step,proof={})=>{
  result.steps.push({step,at:new Date().toISOString(),...proof})
  console.log('SIX',step,JSON.stringify(proof))
}
const preview=async tab=>tab.evaluate(async()=> (await fetch('/preview',{cache:'no-store'})).status)
let labRoot
let prompts=0, crossed=false
async function startTracker(context,ctx,keep,entry) {
  const {lab,db,artists,connect,tls}=context
  const {totp}=await import('./account-lab.mjs')
  const {start}=await import('./six-tracker.mjs')
  assert.equal((await ctx.cookies()).length,0)
  await ctx.route('**/*',async route=>{
    const req=route.request()
    const u=new URL(req.url())
    if(u.protocol!=='https:'||(lan?![entry.origin,...Object.values(lan.origins)].includes(u.origin):!/^127\.0\.0\.[1-6]$/.test(u.hostname))) return route.abort()
    const cookie=(await req.allHeaders()).cookie||''
    if(u.origin!==lab.base && cookie.includes('__Host-psina=')) crossed=true
    if(u.origin===lab.base && u.pathname==='/auth/login' && req.method()==='POST')prompts++
    return route.continue()
  })
  // Enrollment exercised the previous and +1 OTP slots. Avoid a replay on fast hosts.
  const remaining=65000-(Date.now()-Date.parse(result.started))
  if(remaining>0)await new Promise(resolve=>setTimeout(resolve,remaining))
  if(lan){
    const landing=await ctx.newPage()
    const response=await landing.goto(entry.origin)
    assert.equal(response.status(),200)
    assert.equal(await landing.locator('a').count(),6)
    assert.equal((await response.serverAddr()).ipAddress,lan.ip)
    await landing.close()
    mark('IP entry, HTTPS and six application links verified')
  }
  const prompt=ctx.waitForEvent('page',{timeout:30000}).then(async p=>{
    await p.waitForURL(u=>u.origin===lab.base,{waitUntil:'domcontentloaded',timeout:20000})
    await p.locator('#guest').waitFor()
    assert.equal(new URL(p.url()).origin,lab.base)
    const fill=(k,v)=>p.locator('#access [name='+k+']').fill(v)
    await fill('login',artists.a.login)
    await fill('password',artists.a.password)
    await fill('code',totp(artists.a.seed))
    await p.locator('#submit').click()
  })
  const [tracker]=await Promise.all([start({lab,db,artists,connect,tls,ctx,owner:context.owner,product:context.product}).then(keep),prompt])
  assert.equal(prompts,1)
  mark('POTaskUHA psina-serve: first login from empty Chrome profile via issuer password and OTP, one team task')
  return tracker
}
async function addClients({context,ctx,keep,tracker,shnir,lode,issue,revision,page,exact}) {
  const {lab,db,artists,connect,tls,binding}=context
  labRoot=db.root
  const args={lab,db,artists,connect,tls,ctx}
  mark('Tide build, Shnir card, Smelter exact attempt, Lode r2 at HEAD r3')
  const wiki=keep(await kbStart(args))
  mark('SHARillA signed in, article read, edit denied')
  const sites=[binding,shnir.site,lode.site,tracker,wiki]
  const ids=sites.map(s=>s.clientId)
  assert.equal(new Set(ids).size,5)
  const hosts=sites.map(s=>new URL(s.redirectUri||s.origin).hostname)
  const issuerHost=new URL(lab.base).hostname
  assert.equal(new Set([...hosts,issuerHost]).size,6)
  const prove=async()=>{
    // Require one login session on the issuer, five different live issuances.
    const {rows}=await db.migrator.query(
      'SELECT count(distinct client_id)::int AS clients,count(distinct sid)::int AS grants '+
      'FROM psina.oidc_grants WHERE principal_id=$1 AND client_id=ANY($2::text[]) '+
      'AND revoked_at IS NULL AND expires_at>clock_timestamp() GROUP BY session_id '+
      'HAVING count(distinct client_id)=5',[artists.a.id,ids])
    assert.equal(prompts,1)
    assert.equal(crossed,false)
    assert.equal(rows.length,1)
    assert.equal(rows[0].clients,5)
    assert(rows[0].grants>=5)
    const active=new Set(ctx.pages().map(p=>new URL(p.url()).hostname))
    assert(hosts.every(h=>active.has(h)))
    const cookies=await ctx.cookies()
    for(const c of cookies.filter(c=>c.name.startsWith('__Host-'))) {
      assert(c.httpOnly && c.secure && [issuerHost,...hosts].includes(c.domain))
    }
    const tokens=cookies.filter(c=>['__Host-smelter','__Host-shnir','__Host-lode','__Host-potask-managed','__Host-psina'].includes(c.name))
    assert.equal(tokens.length,5)
    assert.equal(new Set(tokens.map(c=>c.value)).size,5)
    assert.equal(new Set(tokens.map(c=>c.domain)).size,5)
  }
  async function stable() {
    await Promise.all([tracker.check(),wiki.check(),exact()])
    assert.equal(await page.evaluate(async()=> (await fetch('/session',{cache:'no-store'})).status),200)
  }
  await stable()
  assert.equal(await preview(issue),200)
  assert.equal(await preview(revision),200)
  await prove()
  mark('one live issuer session, five different OIDC clients, five open apps',{hosts:6,clients:5})
  await wiki.revoke(async()=>{
    await tracker.check()
    await exact()
    assert.equal(await page.evaluate(async()=> (await fetch('/session',{cache:'no-store'})).status),200)
    assert.equal(await preview(issue),200)
    assert.equal(await preview(revision),200)
  })
  await stable()
  mark('SHARillA local ACL: URL 404, list and search empty, other four clients active, r1 restored read-only')
  await tracker.revoke()
  await stable()
  assert.equal(await preview(issue),200)
  assert.equal(await preview(revision),200)
  await prove()
  mark('team.tasks revoked, old cookie denied after regrant, fresh login, peers unaffected')
  return {
    async logout(){
      const {rows}=await db.migrator.query(
        'WITH live AS (SELECT sid,client_id,session_id FROM psina.oidc_grants WHERE principal_id=$1 AND client_id=ANY($2::text[]) AND revoked_at IS NULL AND expires_at>clock_timestamp()) '+
        'SELECT sid FROM live WHERE session_id IN (SELECT session_id FROM live GROUP BY session_id HAVING count(distinct client_id)=5)',[artists.a.id,ids])
      const sids=rows.map(row=>row.sid)
      assert(sids.length>=5)
      // PSina keeps the anti-CSRF value in the login tab's per-origin sessionStorage.
      const account=ctx.pages().find(tab=>new URL(tab.url()).origin===tracker.origin)
      assert(account)
      await account.goto(lab.base+'/account')
      await account.locator('main:not([aria-busy]) #logout-all').waitFor()
      account.once('dialog',d=>d.accept())
      await account.locator('#logout-all').click()
      await account.locator('#guest').waitFor()
      mark('global logout requested from PSina browser')
      let count=0,receipts=0
      for(let i=0;i<100;i++){
        const status=await db.migrator.query(
          'SELECT count(distinct g.client_id)::int AS clients, count(*)::int AS receipts '+
          'FROM psina.logout_queue q JOIN psina.oidc_grants g USING(sid) '+
          'WHERE q.sid=ANY($1::uuid[]) AND q.ack_at IS NOT NULL AND g.revoked_at IS NOT NULL',[sids])
        count=status.rows[0].clients
        receipts=status.rows[0].receipts
        if(count===5&&status.rows[0].receipts===sids.length)break
        await new Promise(resolve=>setTimeout(resolve,200))
      }
      mark('global logout acknowledgements',{clients:count,receipts,expected:sids.length})
      assert.equal(count,5)
      assert.equal(receipts,sids.length)
      await account.goto(tracker.origin)
      await Promise.all([tracker.outage(),wiki.outage()])
      assert.equal(await preview(issue),403)
      assert.equal(await preview(revision),403)
      const smStatus=await page.evaluate(async()=> (await fetch('/session',{cache:'no-store'})).status)
      assert([401,403].includes(smStatus),'Smelter session was not denied')
      mark('all five clients rejected their previous sessions after logout')
      // M10 continues with a new operator login to verify final runs.read revocation.
      const user=artists.a
      const {totp}=await import('./account-lab.mjs')
      const client=lab.client(user.login)
      const auth=await client.post('login',{login:user.login,password:user.password,code:totp(user.seed,1)})
      assert.equal(auth.status,200)
      user.client=client
    },
    async afterShnir(){await stable();mark('Shnir revoked, Smelter, Lode, tracker and wiki still readable')},
    async afterLode(){await stable();mark('Lode revoked, Smelter, tracker and wiki still readable')},
    async restored(){await stable();await prove();mark('five clients active after regrant, stale previews refused')},
    async outage(){await Promise.all([tracker.outage(),wiki.outage()]);mark('PSina stopped, tracker and wiki denied, local wiki owner retained access')}
  }
}
function pin(cert) {
  return createHash('sha256').update(new X509Certificate(cert).publicKey.export({format:'der',type:'spki'})).digest('base64')
}
const hook=registerHooks({load(url,options,next){
  if(url===pathToFileURL(entry).href){
    let src=readFileSync(entry,'utf8').replaceAll('\r\n','\n')
    if(lan)src=reviseSite(src)
    assert(src.includes('await jointCheck({connect,lab,db,artists,'))
    return {format:'module',source:src.replace('await jointCheck({connect,','await jointCheck({owner,product,connect,'),shortCircuit:true}
  }
  if(lan&&url===pathToFileURL(join(sm,'scripts/m10-authority.mjs')).href){
    // Diagnostic labels only. No request bodies, tokens or local user data.
    const source=readFileSync(join(sm,'scripts/m10-authority.mjs'),'utf8').replace(
      'check(response.statusCode===200', "if(response.statusCode!==200)console.log('M10 response',body.action,response.statusCode); check(response.statusCode===200")
    return {format:'module',source,shortCircuit:true}
  }
  if(url!==pathToFileURL(joint).href)return next(url,options)
  let code=readFileSync(joint,'utf8').replaceAll('\r\n','\n')
  function edit(match,replacement){
    assert.equal(code.split(match).length,2,'M10 fixture drift')
    code=code.replace(match,replacement)
  }
  edit('ignoreHTTPSErrors:true',"serviceWorkers:'block'")
  if(lan)reviseJoint(edit)
  else {
    edit('headless:true}',"headless:true,args:['--no-proxy-server','--ignore-certificate-errors-spki-list='+globalThis.sixPin(tls('cert'))]}")
    edit('await signIn(artists.a);','const tracker=await globalThis.sixTracker(context,ctx,keep);')
  }
  edit('await shnir.revoke({offline:true});','const six=await globalThis.sixClients({context,ctx,keep,tracker,shnir,lode,issue,revision,page,exact});\n    await shnir.revoke({offline:true});')
  edit('await lode.revoke({offline:true});','await six.afterShnir();\n    await lode.revoke({offline:true});')
  edit('await denied(revision);','await denied(revision);\n    await six.afterLode();')
  edit('await lab.shutdown();','await six.restored();\n    if(process.env.SIX_EXIT==="global"){await six.logout();return;}\n    await lab.shutdown();')
  edit('await Promise.all([denied(issue),','await Promise.all([six.outage(),denied(issue),')
  return {format:'module',source:code,shortCircuit:true}
}})
globalThis.sixTracker=startTracker
globalThis.sixPin=pin
globalThis.sixClients=addClients
const out=join(root,'target','six-'+Date.now()+'.json')
mkdirSync(join(root,'target'),{recursive:true})
try {
  assert.equal(env.SMELTER_M10_JOINT,'1')
  assert.equal(env.SMELTER_M10_TIDE,'1')
  process.chdir(sm)
  process.argv=[process.execPath,entry,root]
  await import(pathToFileURL(entry))
  assert(labRoot && !existsSync(labRoot),'disposable lab was not removed')
  assert.equal(crossed,false)
  assert.equal(prompts,manual?0:1)
  mark(manual?'Operator window closed, temporary lab removed':globalExit?'fresh Smelter login, final runs.read revocation and lab cleanup passed':'all outage checks, Smelter recovery, read-only viewer restrictions and temporary lab cleanup passed')
  result.success=true
} catch (error) {
  result.success=false
  result.error=error.code||error.name
  console.error('SIX failed',result.error, String(error.message).split('\n')[0].replace(/[a-zA-Z0-9_=-]{24,}/g,'[redacted]').slice(0,118),String(error.stack).split('\n').filter(l=>l.trim().startsWith('at ')).slice(0,9).join('\n'))
  process.exitCode=1
} finally {
  hook.deregister()
  result.finished=new Date().toISOString()
  writeFileSync(out,JSON.stringify(result,null,2)+'\n',{flag:'wx'})
  console.log('SIX report',out)
}
