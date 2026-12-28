// T213 / T216. Observe the release client's normal Matrix exchanges.
// Do not print browser errors or traces. Both may disclose SSO session data.
import {createHash,X509Certificate} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {createServer} from 'node:net';
import {join} from 'node:path';
import {chromium} from 'playwright-core';
import {exchange} from '../../scripts/account-lab.mjs';
import {startWorkspace} from '../../workspace/server.mjs';
import {startElement} from './element.mjs';

const check=ok=>{if(!ok)throw Error('messenger_browser');};
const login=/^\/_matrix\/client\/(?:v3|r0)\/login$/;
const sync=/^\/_matrix\/client\/(?:v3|r0)\/sync$/;
const sso=/^\/_(?:matrix\/client\/(?:v3|r0)|synapse\/client)\/login\/sso\/redirect(?:\/[^/]+)?$/;

async function portal(lab,cert,key){
  const host='127.0.0.1';
  const port=createServer();
  port.listen(0,host);
  await once(port,'listening');
  const origin='https://localhost:'+port.address().port;
  await new Promise(ok=>port.close(ok));
  const pair=lab.command('oidc-client','workspace',origin+'/callback',origin+'/backchannel');
  return startWorkspace({host,origin,issuer:lab.base,ca:lab.ca,cert,key,
    clientId:pair.client_id,clientSecret:pair.client_secret});
}

export async function withBrowser(ctx,test){
  const {lab,origin,project,installation}=ctx;
  const pem=name=>readFileSync(join(lab.db.root,'tls',name+'.pem'));
  const cert=pem('cert'),key=pem('key');
  const pin=createHash('sha256').update(new X509Certificate(cert).publicKey
    .export({format:'der',type:'spki'})).digest('base64');
  const site=await startElement({origin,cert,key});
  const element=site.origin;
  let browser,workspaceServer;
  try{
    browser=await chromium.launch({channel:'chrome',headless:true,args:[
      '--ignore-certificate-errors-spki-list='+pin,'--no-proxy-server','--host-resolver-rules=MAP localhost 127.0.0.1'
    ]});

    async function signIn(person,expectedUserId,{workspace=false}={}){
      let stage='context',session,timer;
      try {
        if(workspace)workspaceServer??=await portal(lab,cert,key);
        const allowed=new Set([origin,lab.base,element]);
        if(workspace)allowed.add(workspaceServer.origin);
        session=await browser.newContext({locale:'en-GB',viewport:{width:1440,height:960},serviceWorkers:'block'});
        session.setDefaultTimeout(25000);
        const pair=/^__Host-psina=([^;]+)$/.exec(person.client.cookie);
        check(pair && expectedUserId);
        await session.addCookies([{name:'__Host-psina',value:pair[1],url:lab.base+'/',
          httpOnly:true,secure:true,sameSite:'Strict'}]);
        await session.route('**/*',route=>{
          const url=new URL(route.request().url());
          if(allowed.has(url.origin))return route.continue();
          return route.abort('blockedbyclient');
        });
        const page=await session.newPage();
        const finished=Promise.withResolvers();
        let loginData,viaSSO=false,callback=false,returned,workspaceJump=false,verified=false;
        const complete=()=>finished.resolve(false);
        page.on('request',req=>{
          if(verified)return;
          const url=new URL(req.url());
          if(workspace && url.origin===workspaceServer.origin && /^\/go\/[A-Za-z0-9_-]{43}$/.test(url.pathname))
            workspaceJump=true;
          if(url.origin===element && url.pathname==='/' && !returned)stage='element';
          if(url.origin===origin && req.method()==='GET' && login.test(url.pathname))stage='login_flows';
          if(url.origin===origin && sso.test(url.pathname)){
            stage='sso';
            try{viaSSO=new URL(url.searchParams.get('redirectUrl')).origin===element;}
            catch{complete();}
          }
          if(url.origin===origin && url.pathname==='/_synapse/client/oidc/callback'){
            stage='callback';
            callback=url.searchParams.has('code') && url.searchParams.has('state');
          }
          if(url.origin===element && url.searchParams.has('loginToken')){
            stage='token_return';
            returned=url.searchParams.get('loginToken');
          }
        });
        page.on('response',async response=>{
          try{
            if(verified)return;
            const req=response.request();
            const url=new URL(response.url());
            if(url.origin!==origin)return;
            if(req.method()==='POST' && login.test(url.pathname)){
              stage='token_login';
              check(viaSSO && callback && returned && (!workspace || workspaceJump));
              const body=req.postDataJSON();
              check(body?.type==='m.login.token' && body.token===returned && response.status()===200);
              returned=null;
              loginData=response.json();
              const result=await loginData;
              check(result.user_id===expectedUserId && result.access_token && result.device_id);
              stage='client_sync';
            }
            if(req.method()==='GET' && sync.test(url.pathname) && response.status()===200 && loginData){
              const result=await loginData;
              check((await req.headerValue('authorization'))==='Bearer '+result.access_token);
              check(typeof (await response.json()).next_batch==='string');
              verified=true;
              finished.resolve(result);
            }
          }catch{complete();}
        });
        if(workspace){
          stage='portal';
          await page.goto(workspaceServer.origin+'/');
          await page.locator('#login').click();
          await page.locator('#logout').waitFor({state:'visible'});
          const select=page.locator('#project');
          if(await select.inputValue()!==project)await select.selectOption(project);
          stage='card';
          check(/^[a-zA-Z0-9_-]+$/.test(installation));
          const card=page.locator('#cards [data-installation="'+installation+'"]');
          await card.waitFor({state:'visible'});
          check(await card.getAttribute('data-template')==='action');
          await card.locator('[data-action="open"]').click();
        }else{
          stage='element';
          await page.goto(element+'/',{waitUntil:'commit'});
        }
        timer=setTimeout(complete,60000);
        const result=await finished.promise;
        clearTimeout(timer);
        check(result && result.user_id===expectedUserId && new URL(page.url()).origin===element);
        stage='whoami';
        const response=await exchange(origin+'/_matrix/client/v3/account/whoami',lab.ca,'GET',
          {Authorization:'Bearer '+result.access_token});
        check(response.status===200);
        const me=JSON.parse(response.raw);
        check(me.user_id===expectedUserId && me.device_id===result.device_id && me.is_guest!==true);
        return {userId:me.user_id,deviceId:me.device_id,accessToken:result.access_token,refreshToken:result.refresh_token,
          close:()=>session.close()};
      }catch{
        clearTimeout(timer);
        await session?.close().catch(()=>{});
        throw Error('element_'+stage);
      }
    }

    async function closePortal(){
      check(workspaceServer);
      const endpoint=workspaceServer.origin;
      await workspaceServer.close();
      workspaceServer=undefined;
      return endpoint;
    }
    return await test({element,signIn,closePortal,browserVersion:browser.version()});
  }finally{
    await browser?.close().catch(()=>{});
    await workspaceServer?.close().catch(()=>{});
    await site.close();
  }
}
