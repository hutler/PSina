// Launch the real tracker via the operator entry point after isolated enrollment.
import assert from 'node:assert/strict'
import {fork} from 'node:child_process'
import {randomUUID,createHash} from 'node:crypto'
import {once} from 'node:events'
import {readFileSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {setTimeout as wait} from 'node:timers/promises'
import {access} from './access-lab.mjs'

export async function start({lab,db,artists,connect,tls,ctx,owner,product}) {
  const root=process.env.POTASK_ROOT
  const {fixture,exchange,binary}=await import(pathToFileURL(join(root,'tests/psina-fixture.mjs')))
  const net=globalThis.sixNetwork
  const clientOrigin=net?.origins.tasks
  const {origin:bootstrap,site,team,server,dataDir}=await fixture({lab,db,connect,tls,host:'127.0.0.5',peerName:'e',clientOrigin})
  const origin=clientOrigin??bootstrap
  const save=(name,data)=>{
    const dest=join(db.root,'potask-'+name)
    writeFileSync(dest,data,{flag:'wx',mode:0o600})
    return dest
  }
  let page,child,done
  const close=async()=>{
    await page?.close().catch(()=>{})
    if(child){
      if(child.connected) child.disconnect()
      await Promise.race([done,wait(5000,undefined,{ref:false})])
      if(child.exitCode===null && child.signalCode===null)child.kill()
      await done
    }
    await server.close()
  }
  try{
    await site.setMode('managed')
    await site.grant(team)
    const {mode,pilot,inventory_id:inventoryId}=site.client.state()
    site.stopAdapter()
    await server.close()
    const config=save('operator.json',JSON.stringify({
      binary,binarySha256:createHash('sha256').update(readFileSync(binary)).digest('hex'),
      dataDir,origin,...(net?{lanIp:net.ip}:{}),psinaRoot:process.cwd(),issuer:lab.base,adapterOrigin:lab.adapterBase,
      caFile:'tls/ca.pem',certificateFile:'tls/e-cert.pem',keyFile:'tls/e-key.pem',
      clientId:site.clientId,clientSecretFile:save('client.secret',site.clientSecret),
      installation:site.installation,project:site.project,localProject:site.local_project,team:team.object_id,
      policyFile:'potaskuha-e.sqlite',mode,pilot,inventoryId,
      links:[...site.links].map(([subject,{local_id,link_id}])=>({subject,local_id,link_id})),
    }))
    child=fork(join(root,'scripts/psina-serve.mjs'),['--config',config],{silent:true,windowsHide:true})
    done=once(child,'exit')
    child.stderr.resume()
    assert(await Promise.race([done.then(()=>false),once(child.stdout,'data').then(([s])=>s.toString().includes(origin)),
      wait(18000,false,{ref:false})]),'POTaskUHA operator startup')
    if(net){
      const privateApi=await exchange(origin+'/api/v1/projects',lab.ca,'GET')
      assert.equal(privateApi.status,403)
      assert.equal((await exchange(origin+'/psina/start',lab.ca,'POST',{'X-Potask':'1',Origin:lab.base})).status,401)
      // Use a different valid SAN so the request reaches the HTTP Host check after TLS.
      assert.equal((await exchange(origin+'/health',lab.ca,'GET',{Host:'psina.studio.test:8445'})).status,403)
      if(!ctx)return {origin,clientId:site.clientId,close}
    }
    page=await ctx.newPage()
    page.setDefaultTimeout(20000)
    const button=page.getByRole('button',{name:'Войти через PSina'})
    const read=()=>page.evaluate(async()=>{
      const r=await fetch('/psina/tasks',{headers:{'X-Potask':'1'},cache:'no-store'})
      const body=await r.json()
      return {status:r.status,visible:body.items?.length===1 && body.items[0].title==='Освещение маяка',empty:!body.items}
    })
    async function check(){
      const r=await read()
      assert(r.status===200 && r.visible)
      await page.locator('#psinaList').getByText('Освещение маяка').waitFor()
    }
    async function login(){
      await button.click()
      await page.locator('#psinaList').getByText('Освещение маяка').waitFor()
      await check()
    }
    async function denied(){
      const r=await read()
      assert(r.status===401 && r.empty)
    }
    async function revoke(){
      const cookie=(await ctx.cookies(origin)).find(c=>c.name==='__Host-potask-managed')
      assert(cookie?.httpOnly && cookie.secure)
      await site.revoke(team,{offline:true})
      await denied()
      // The separate operator process is the sole subscriber. Re-approve via the
      // issuer API; do not reconnect the provisioning adapter to force a sync.
      const project=site.project,profile=randomUUID(),subject=artists.a.id
      const rules=[{...team,product:site.kind,installation_id:site.installation,days:2}]
      const {version}=await access(owner,'publish',{project,profile,expected:0,rules})
      const expires=new Date(Date.now()+86400000).toISOString()
      const batch=await access(owner,'draft',{project,profile,version,subject,teams:[],expires})
      assert.equal(batch.requests.length,1)
      let [row]=batch.requests
      for(const [actor,action] of [[owner,'submit'],[owner,'lead'],[product,'owner']])
        row=await access(actor,action,{id:row.id,expected:row.version})
      const replay=()=>exchange(origin+'/psina/tasks',lab.ca,'GET',{'X-Potask':'1',Cookie:cookie.name+'='+cookie.value})
      assert.equal((await replay()).status,401)
      await button.waitFor()
      await login()
      const matrix=await access(owner,'matrix',{project,subject})
      assert.equal(matrix.requests.find(r=>r.id===row.id).status,'confirmed')
      assert.equal((await replay()).status,401)
    }
    await page.goto(origin)
    await login()
    return {origin,clientId:site.clientId,check,revoke,outage:denied,close}
  } catch(error) {
    await close()
    throw error
  }
}
