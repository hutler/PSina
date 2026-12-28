// Isolated participant in PSina-968. The caller owns the issuer, browser and lab.
import assert from 'node:assert/strict'
import {spawn,execFileSync} from 'node:child_process'
import {randomBytes,createHash} from 'node:crypto'
import {once} from 'node:events'
import {constants} from 'node:fs'
import {access,lstat,mkdtemp,readFile,writeFile,rm} from 'node:fs/promises'
import {join,isAbsolute} from 'node:path'
import {createInterface} from 'node:readline'
import {pathToFileURL} from 'node:url'

function verifyUbuntu(bytes){
  // The tested v0.8.0 package contains a 64-bit little-endian x86-64 PIE.
  assert(bytes.length>=64 && bytes.subarray(0,7).equals(Buffer.from('7f454c46020101','hex')),
    'Expected an ELF64 little-endian executable')
  assert.equal(bytes.readUInt16LE(16),3,'Expected ET_DYN')
  assert.equal(bytes.readUInt16LE(18),62,'Expected EM_X86_64')
  assert.equal(bytes.readUInt32LE(20),1,'Unexpected ELF version')
  assert.equal(createHash('sha256').update(bytes).digest('hex'),
    'bb3dab1ba2c1d85d906680bab8ea53c1f757566d5e84dc0b150f8b0b451091ac',
    'Expected SHARillA v0.8.0 Ubuntu 24.04 x64 executable')
}

async function getBinary(root,dir){
  if(process.platform==='linux'){
    assert.equal(process.arch,'x64')
    const exe=process.env.SHARILLA_BINARY
    assert(exe&&isAbsolute(exe),'Set SHARILLA_BINARY to the unpacked Ubuntu executable')
    assert((await lstat(exe)).isFile(),'Expected a regular file')
    await access(exe,constants.X_OK)
    verifyUbuntu(await readFile(exe))
    return exe
  }
  if(process.env.SHARILLA_BINARY){
    assert(isAbsolute(process.env.SHARILLA_BINARY))
    return process.env.SHARILLA_BINARY
  }
  if(process.env.SHARILLA_ZIP){
    const zip=process.env.SHARILLA_ZIP
    assert(isAbsolute(zip))
    const bytes=await readFile(zip)
    assert.equal(createHash('sha256').update(bytes).digest('hex'),
      '78254abeacc2770f918a9061c3536bc288c040a8e2166b0c93f1dcabee875cee','Expected the tested v0.8.0 Windows x64 archive')
    const binary=join(dir,'sharilla.exe')
    const exe=execFileSync('tar.exe',['-xOf',zip,'sharilla.exe'],{
      maxBuffer:32*1024*1024,windowsHide:true,timeout:20000})
    assert.equal(createHash('sha256').update(exe).digest('hex'),
      '03b40f77d9cc514fd59d277e125f98cf3aadbc1b2b62430daa50c5a8cdc258ed')
    await writeFile(binary,exe,{flag:'wx',mode:0o700})
    return binary
  }
  return join(root,'target','debug',process.platform==='win32'?'sharilla.exe':'sharilla')
}

export async function start({lab,db,artists,connect,tls,ctx}){
  // Read-only OIDC binding. No adapter grants or connect() calls are needed.
  const root=process.env.SHARILLA_ROOT
  assert(root&&isAbsolute(root),'Set SHARILLA_ROOT to the absolute SHARillA checkout')
  const {endpoint,client}=await import(pathToFileURL(join(root,'web/tests/lan.mjs')))
  const dir=await mkdtemp(join(db.root,'sharilla-'))
  let child,done,page,cleanup
  function close(){
    return cleanup??=(async()=>{
      await page?.close({runBeforeUnload:false}).catch(()=>{})
      if(child?.pid && child.exitCode===null && child.signalCode===null)child.kill()
      await done
      await rm(dir,{recursive:true,force:true,maxRetries:6,retryDelay:200})
    })()
  }
  let stage='configure'
  try{
    const exe=await getBinary(root,dir)
    const net=globalThis.sixNetwork
    const {origin,args}=net?{origin:net.origins.kb,args:['--listen',net.ip+':8449','--origin',net.origins.kb]}:await endpoint('127.0.0.6')
    const {client_id:clientId,client_secret}=lab.command('oidc-client','web',origin+'/callback',origin+'/backchannel')
    const save=async(name,value)=>{
      const file=join(dir,name)
      await writeFile(file,value,{flag:'wx',mode:0o600})
      return file
    }
    const owner=randomBytes(32).toString('base64url')
    const flags=[...args,'--db',join(dir,'pilot.db'),'--files',join(dir,'files'),
      '--tls-cert',await save('server.pem',tls('cert')),'--tls-key',await save('server.key',tls('key')),
      '--owner-key-file',await save('owner.key',owner),'--issuer',lab.base,'--client='+clientId,
      '--reader='+artists.a.id,'--ca',await save('ca.pem',lab.ca),
      '--client-secret-file',await save('client.secret',client_secret)]
    stage='start real server'
    const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>/^(path|systemroot|windir|tmp|temp|home|userprofile|localappdata)$/i.test(k)))
    child=spawn(exe,flags,{cwd:dir,env,windowsHide:true,stdio:['ignore','pipe','ignore']})
    done=once(child,'close').catch(()=>{})
    const lines=createInterface({input:child.stdout})
    const controller=new AbortController()
    const timer=setTimeout(()=>controller.abort(),20000)
    try{
      const result=await Promise.race([once(lines,'line',{signal:controller.signal}),done.then(()=>[])])
      assert.equal(result[0],origin)
    }finally{clearTimeout(timer);controller.abort();lines.close()}
    const fetch=client(lab.ca)
    const call=(path,key,data,method=data?'POST':'GET')=>fetch(origin+path,{
      method,headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},
      body:data?JSON.stringify(data):undefined})
    stage='create article in isolated database'
    const doc={title:'Общая проверка',body:'SHARillA pilot '+randomBytes(8).toString('hex'),base_revision:0}
    const created=await call('/api/v1/pages',owner,doc)
    assert.equal(created.status,200)
    const path='/api/v1/pages/'+(await created.json()).id
    if(net&&!ctx)return {origin,clientId,close}
    stage='browser web OIDC'
    page=await ctx.newPage()
    page.setDefaultTimeout(20000)
    await page.goto(origin)
    const [reply]=await Promise.all([
      page.waitForResponse(r=>r.url()===origin+'/auth/psina/finish'&&r.request().method()==='POST'),
      page.getByText('Войти через PSina',{exact:true}).click()
    ])
    assert.equal(reply.status(),200)
    const {session}=await reply.json()
    stage='render readable article'
    await page.getByText(doc.body,{exact:true}).waitFor()
    async function read(key){
      const response=await call(path,key)
      assert.equal(response.status,200,'Expected article read')
      const record=await response.json()
      assert.equal(record.revision,1)
      assert.equal(record.body,doc.body)
    }
    async function check(){
      await read(session)
      const edit=await call(path,session,{...doc,body:'forbidden',base_revision:1},'PUT')
      assert.equal(edit.status,403,'The bound PSina reader must not edit')
      await read(session)
      assert(await page.getByText(doc.body,{exact:true}).isVisible())
    }
    async function revoke(confirmOthers){
      const id=path.split('/').at(-1)
      const pages='/api/v1/pages'
      const query='/api/v1/search?q='+encodeURIComponent('проверка')
      async function json(route,token){
        const res=await call(route,token)
        assert.equal(res.status,200)
        return res.json()
      }
      async function policy(psina){
        const {stamp}=(await json(pages,owner)).spaces.find(space=>space.id==='main')
        const result=await call('/api/v1/tree',owner,{action:'policy',id,stamp,rule:{groups:null,psina}})
        assert.equal(result.status,200)
      }
      async function hidden(){
        const previous=await call(path,session)
        assert.equal(previous.status,404,'Old article URL must be closed in the live session')
        assert.equal(await previous.text(),'')
        assert.equal((await json(pages,session)).pages.length,0)
        assert.deepEqual(await json(query,session),{total:0,results:[],suggestions:[]})
        await read(owner)
      }
      const refresh=async()=>{
        await page.locator('header .tools button').filter({hasText:'Обновить'}).click()
      }
      await check()
      assert.equal((await json(query,session)).total,1)
      await policy(false)
      try{
        await hidden()
        await refresh()
        await page.getByText(doc.body,{exact:true}).waitFor({state:'detached'})
        assert.equal(await page.locator('nav .node').count(),0)
        await confirmOthers()
        await hidden()
      }finally{
        await policy(true)
      }
      await read(session)
      await refresh()
      await page.getByText(doc.body,{exact:true}).waitFor()
      assert.equal((await json(query,session)).total,1)
      await check()
    }
    async function outage(){
      const denied=await call(path,session)
      assert.equal(denied.status,401,'Closed on failed userinfo')
      assert.equal(await denied.text(),'')
      await read(owner)
    }
    stage='read r1 and reject PUT'
    await check()
    return {origin,clientId,check,revoke,close,outage}
  }catch(error){
    await close()
    throw Error('SHARillA six: '+stage+' ('+(error.code||error.name)+')')
  }
}
