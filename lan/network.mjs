import assert from 'node:assert/strict'
import {createHash,X509Certificate} from 'node:crypto'
import {createServer} from 'node:https'
import {spawn,execFileSync} from 'node:child_process'
import {once} from 'node:events'
import {readFileSync,writeFileSync,mkdirSync,existsSync,unlinkSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {createInterface} from 'node:readline'
import {profile,preflight,origins} from './profile.mjs'
const env=process.env
globalThis.sixStart=Date.now()
const ip=env.SIX_LAN_IP
export const manual=env.SIX_EXIT==='pilot'
export const lan=ip?{...await preflight(ip),origins}:null
const spki=cert=>createHash('sha256').update(new X509Certificate(cert).publicKey.export({format:'der',type:'spki'})).digest('base64')
const pinArgs=(addr,pin)=>['--no-proxy-server','--host-resolver-rules=MAP *.studio.test '+addr,'--ignore-certificate-errors-spki-list='+pin]
export function reviseSite(src){
  // Same ignored test executable built by cargo test --no-run on the pinned checkout.
  const a=src.indexOf("const r=spawnSync('cargo'")
  const b=src.indexOf("{cwd:sm,stdio:'inherit'",a)
  assert(a>0&&b>a)
  src=src.slice(0,a)+"const r=spawnSync(bin('seed-test'),['server::channels::tests::psina_seed','--ignored','--exact'],"+src.slice(b)
  assert(src.includes("'https://127.0.0.1:8443/callback'"))
  return src.replace("'https://127.0.0.1:8443/callback'",JSON.stringify(origins.smelter+'/callback'))
    .replace("await browserCheck({site,","if(!joint) await browserCheck({site,")
    // Finish a pending background poll before the local logout advances the feed.
    // The pinned authority performs its own two mandatory post-logout syncs.
    .replace("await session.logout();","clearInterval(timer); await site.sync(); console.log('Smelter: local logout'); await session.logout();")
    .replace("const second=await login();","console.log('Smelter: re-entry'); const second=await login();")
    .replace("const live=await login();","console.log('Smelter: restarted'); const live=await login();")
    .replace("const {pipeline}=await session.run","console.log('Smelter: attempt'); const {pipeline}=await session.run")
    .replace('const fresh=await login();',"if(process.env.SIX_EXIT==='pilot')return; const fresh=await login();")
}
export function reviseJoint(edit) {
  edit('shnirPeer({...context,build})','shnirPeer({...context,build,redirectUri:globalThis.sixNetwork.origins.shnir+"/callback"})')
  edit('lodePeer(context)','lodePeer({...context,redirectUri:globalThis.sixNetwork.origins.lode+"/callback"})')
  edit("const web={routes,key:","const web={routes,listen:globalThis.sixNetwork.ip,key:")
  edit("const {chromium}=await import", "const entry=keep(await globalThis.portal(context,card.url,source.url,routes.buildURL(build))); if(process.env.SIX_EXIT==='pilot')return await globalThis.operator(context,keep,entry); const {chromium}=await import")
  edit('const browser=keep(await chromium.launch({executablePath:process.env.SMELTER_CHROME,headless:true}));',
    "const browser=keep(await globalThis.networkBrowser(chromium,entry));")
  edit("await signIn(artists.a);","const tracker=await globalThis.sixTracker(context,ctx,keep,entry);")
}
export async function portal({tls,db},card,revision,run){
  const origin='https://'+ip+':8450'
  const pin=spki(tls('cert'))
  const key=join(db.root,'tls','key.pem')
  const cert=execFileSync('openssl',['req','-new','-x509','-days','1','-subj','/CN='+ip,'-addext','subjectAltName=IP:'+ip,'-key',key])
  assert.equal(spki(cert),pin)
  const links=[['POTaskUHA',origins.tasks],['PSina',origins.psina+'/account'],['Shnir',card],['Smelter',run],['Lode',revision],['SHARillA',origins.kb]]
  const tiles=links.map(([name,url])=>{
    assert(Object.values(origins).includes(new URL(url).origin))
    return '<a rel="noopener noreferrer" target="_blank" href="'+String(url).replaceAll('&','&amp;').replaceAll('"','&quot;').replaceAll('<','&lt;')+'">'+name+' ↗</a>'
  }).join('')
  const html='<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Tide · Стенд</title><style>body{background:#101f2a;color:#ecf0f3;font:18px/1.5 system-ui;max-width:760px;margin:9vh auto;padding:24px}h1{font-size:clamp(34px,6vw,58px);letter-spacing:-.04em;margin:12px 0}small{color:#69dcc0;letter-spacing:.14em}section{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:36px 0}a{padding:24px 18px;font-weight:600;background:#20384a;color:#fff;text-decoration:none;border-radius:12px}a:hover,a:focus{background:#acf5e3;color:#0b2129}p{color:#becddb}</style><small>TIDE · UBUNTU 24.04</small><h1>Тестовый стенд</h1><p>Откройте POTaskUHA и выберите «Войти через PSina». Пароль и код вводите только на psina.studio.test:8443. Остальные приложения откроются с тем же аккаунтом.</p><section>'+tiles+'</section><p>Для проверки сборки начните с карточки Shnir. В ней есть ссылка на попытку в Smelter и далее на ревизию Lode. Для общего выхода откройте PSina в исходной вкладке входа.</p><small>'+ip+' · ВРЕМЕННЫЕ ДАННЫЕ</small></html>'
  const server=createServer({cert,key:tls('key'),minVersion:'TLSv1.2'},(req,res)=>{
    res.setHeader('Cache-Control','no-store')
    res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
    res.setHeader('Referrer-Policy','no-referrer')
    if(req.url!=='/'||req.headers.host!==ip+':8450'||req.method!=='GET'||req.headers.authorization){res.writeHead(404);res.end();return}
    res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});res.end(html)
  })
  server.listen(8450,ip)
  await once(server,'listening')
  return {pin,origin,async close(){const done=once(server,'close');server.close();server.closeAllConnections();await done}}
}
export async function networkBrowser(chromium,entry){
  if(env.SIX_CI_NS!=='1')return chromium.launch({headless:true,executablePath:env.SMELTER_CHROME,args:pinArgs(ip,entry.pin)})
  // Only the disposable Actions client has a browser server. No VDS control port.
  assert.equal(ip,'192.168.56.10')
  const child=spawn('sudo',['-n','ip','netns','exec','pilotclient','runuser','-u',process.env.USER,'--',
    process.execPath,join(import.meta.dirname,'ci-browser.mjs'),ip,entry.pin,env.SMELTER_CHROME],
    {stdio:['pipe','pipe','inherit']})
  const lines=createInterface({input:child.stdout})
  const signal=AbortSignal.timeout(25000)
  try {
    const [url]=await Promise.race([once(lines,'line',{signal}),once(child,'exit',{signal}).then(()=>{throw Error('Network client stopped')})])
    assert(url.startsWith('ws://192.168.56.11:'))
    const browser=await chromium.connect(url,{timeout:15000})
    const close=browser.close.bind(browser)
    browser.close=async()=>{try{await close()}finally{child.stdin.end()}}
    return browser
  }catch(e){child.stdin.end();throw e}finally{lines.close()}
}
export async function operator(context,keep,entry) {
  const {start}=await import('../scripts/six-tracker.mjs')
  const {start:wiki}=await import('../scripts/six-sharilla.mjs')
  keep(await start(context))
  keep(await wiki(context))
  const {lab,artists}=context
  const files=resolve(env.SIX_SESSION)
  const user=artists.a
  const remaining=65000-(Date.now()-globalThis.sixStart)
  if(remaining>0)await new Promise(r=>setTimeout(r,remaining))
  const access=join(files,'operator.json')
  const pub=join(files,'client')
  mkdirSync(pub,{mode:0o700})
  for (const f of ['open.py','pilot.py']) writeFileSync(join(pub,f),readFileSync(join(import.meta.dirname,f)),{flag:'wx'})
  writeFileSync(join(pub,'ca.pem'),lab.ca,{flag:'wx'})
  writeFileSync(join(pub,'server.json'),JSON.stringify({ip,spki:entry.pin,leaf:createHash('sha256').update(new X509Certificate(context.tls('cert')).raw).digest('hex')})+'\n',{flag:'wx'})
  writeFileSync(access,JSON.stringify({login:user.login,password:user.password,seed:user.seed}),{flag:'wx',mode:0o600})
  try{
    console.log('READY '+entry.origin+'  '+pub)
    console.log('Учетные данные только на VDS. Из папки комплекта выполните ./pilot.sh login')
    const day=env.SIX_WINDOW==='day'
    const duration=(day?16*60:20)*60_000
    const end=performance.now()+duration
    console.log('Лимит работы стенда',day?'16 часов':'20 минут','до',new Date(Date.now()+duration).toISOString())
    console.log('Для штатной остановки выполните ./pilot.sh stop. Данные будут удалены.')
    while(performance.now()<end&&!existsSync(join(files,'stop')))await new Promise(r=>setTimeout(r,500))
  }finally{unlinkSync(access)}
}
