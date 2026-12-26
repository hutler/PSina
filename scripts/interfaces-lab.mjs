import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createPrivateKey,generateKeyPairSync,randomUUID,X509Certificate,createHash} from 'node:crypto';
import {join,resolve} from 'node:path';
import {readFileSync,writeFileSync} from 'node:fs';
import {createInterface} from 'node:readline';
import {chromium} from 'playwright-core';
import {agentEndpoint} from '../examples/adapter/agent.mjs';
import {MachineAdapter} from '../examples/adapter/machine.mjs';
import {signerFromKey} from '../examples/adapter/proof.mjs';

const save=(path,data)=>writeFileSync(path,JSON.stringify(data),{mode:0o600,flag:'wx'});
const check=text=>assert.ok(!/password|Bearer |private.key|access_token|id_token|[?&]state=|__Host-|X-CSRF/i.test(text));
export async function desktop(lab,user) {
  const cert=new X509Certificate(readFileSync(join(lab.db.root,'tls','cert.pem')));
  const spki=createHash('sha256').update(cert.publicKey.export({format:'der',type:'spki'})).digest('base64');
  const browser=await chromium.launch({channel:'chrome',headless:true,
    args:['--ignore-certificate-errors-spki-list='+spki,'--no-proxy-server']});
  try {
    async function workspace(user) {
      const context=await browser.newContext({serviceWorkers:'block',viewport:{width:1440,height:960}});
      await context.addCookies([{name:'__Host-psina',value:user.client.cookie.split('=')[1],
        url:lab.base+'/',httpOnly:true,secure:true,sameSite:'Strict'}]);
      await context.addInitScript(({origin,csrf})=>{
        if(location.origin===origin) sessionStorage.setItem('psina.csrf',csrf);
      },{origin:lab.base,csrf:user.client.csrf});
      const page=await context.newPage();
      page.on('pageerror',()=>errors.push('pageerror'));
      page.on('dialog',dialog=>dialog.type()==='confirm'?dialog.accept():dialog.dismiss());
      page.setDefaultTimeout(9000);
      await page.goto(lab.base+'/account');
      await page.locator('[data-page=profile]').waitFor();
      return page;
    }
    const errors=[];
    const page=await workspace(user),context=page.context();
    const profile=join(lab.db.root,'owner-cli.json');
    const {client_id}=lab.command('oidc-client','cli','http://127.0.0.1/callback');
    save(profile,{issuer:lab.base,client_id,ca_file:lab.caFile});
    const urlFile=join(lab.db.root,'auth.url');
    const login=spawn(lab.service,['login','--profile',profile,'--browser-file',urlFile],{windowsHide:true});
    const ready=Promise.withResolvers();
    let progress='',output='';
    login.stderr.on('data',s=>{progress+=s;if(progress.includes('open_browser'))ready.resolve(true)});
    login.stdout.on('data',s=>output+=s);
    const done=new Promise(resolve=>login.once('close',code=>{ready.resolve(false);resolve(code)}));
    const timer=setTimeout(()=>login.kill(),30000);
    try {
      assert.ok(await ready.promise);
      const handoff=await context.newPage();
      const url=new URL(readFileSync(urlFile,'utf8'));
      assert.equal(url.origin,lab.base);
      await handoff.goto(url.href,{waitUntil:'commit'}).catch(()=>{throw Error('CLI handoff failed')});
      assert.equal(await done,0);
      check(progress+output);
      await handoff.close();
    } finally {clearTimeout(timer);if(login.exitCode===null)login.kill();}
    const cli=(cmd,body,expected=0,...tail)=>{
      const r=spawnSync(lab.service,[cmd,'--profile',profile,...tail],{
        input:body?JSON.stringify(body):'',encoding:'utf8',timeout:20000,windowsHide:true});
      check(r.stdout+r.stderr);
      const data=JSON.parse(r.stdout);
      assert.equal(r.status,expected,cmd+' / '+data.reason);
      return data;
    };
    assert.equal(cli('whoami').data.id,user.id);
    return {browser,cli,page,errors,workspace};
  } catch(e){await browser.close();throw e;}
}

export async function mcpLab(lab,sim,artist) {
  const {db}=lab;
  const pem=kind=>readFileSync(join(db.root,'tls',kind+'.pem'));
  const identity=generateKeyPairSync('ed25519');
  const key_file=join(db.root,'executor.pem');
  writeFileSync(key_file,identity.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600,flag:'wx'});
  const signer=signerFromKey(createPrivateKey(readFileSync(key_file)));
  const registered=await artist.client.post('machine',{action:'register',owner:artist.id,kind:'agent',
    public_key:signer.public_key});
  assert.equal(registered.status,200);
  const {executor_id,version,challenge}=registered.body;
  const {installation}=sim;
  const proof=signer.sign({action:'prove-key',installation,executor_id,version,challenge});
  assert.ok((await sim.send({action:'machine',proof})).ok);
  const machine=new MachineAdapter({file:join(db.root,'mcp.sqlite'),post:sim.send,installation,
    authorize:()=>sim.localPermission,current:p=>p.params.revision===7});
  const server=agentEndpoint({tls:{cert:pem('cert'),key:pem('key')},machine,post:sim.send});
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  const profile=join(db.root,'agent.json');
  save(profile,{product:'https://127.0.0.1:'+server.address().port,ca_file:lab.caFile,key_file,
    executor_id,version,installation});
  const proc=spawn(process.execPath,[resolve('examples/mcp/stdio.mjs'),'--profile',profile],{windowsHide:true});
  const exit=once(proc,'exit');
  let error='';
  proc.stderr.on('data',s=>error+=s);
  const reader=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
  let n=0;
  async function rpc(method,params,id=++n) {
    proc.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
    const timeout=setTimeout(()=>proc.kill(),18000);
    try {
      const {value}=await reader.next();
      assert.ok(value);
      check(value);
      const packet=JSON.parse(value);
      assert.equal(packet.id,id);
      return packet;
    }finally{clearTimeout(timeout);}
  }
  async function close(){
    proc.stdin.end();
    const timeout=setTimeout(()=>proc.kill(),4000);
    try{await exit;}finally{
      clearTimeout(timeout);
      server.closeAllConnections();
      await new Promise(resolve=>server.close(resolve));
      machine.close();
    }
    check(error);
  }
  const invoke=(name,args)=>rpc('tools/call',{name:'psina_'+name,arguments:args});
  const call=async(name,args={},fail=false)=>{
    const {result}=await invoke(name,args);
    assert.equal(result?.isError,fail,name);
    return JSON.parse(result.content[0].text);
  };
  try {
    const init=await rpc('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'A08',version:'1'}});
    assert.ok(init.result.capabilities.tools);
    proc.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    assert.deepEqual((await rpc('tools/list',{})).result.tools.map(t=>t.name),
      ['psina_whoami','psina_list','psina_status','psina_execute','psina_result']);
    assert.equal((await call('whoami')).executor_id,executor_id);
    for(const name of ['issue','revoke','bootstrap','install','approve'])
      assert.equal((await invoke(name,{})).error.code,-32602);
    assert.equal((await invoke('execute',{grant_id:randomUUID(),request_id:randomUUID(),actor:'owner'})).error.code,-32602);
    return {call,close,executor_id,version,machine,signer};
  } catch(e){await close();throw e;}
}
