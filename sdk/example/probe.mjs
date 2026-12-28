// Offline test adapter. Never expose these hooks as application routes.
import {createHash,randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {pathToFileURL} from 'node:url';
import {connect} from '../src/oidc.mjs';
import {bindAccess} from '../src/access.mjs';
import {createJournal} from '../src/index.mjs';
import {serve} from '../conformance/stdio.mjs';
import {createWiki} from './wiki.mjs';

const random=()=>randomBytes(32).toString('base64url');
const denied={error:'denied'},unsupported={error:'unsupported'};

async function login({issuer,client_id:clientId,jwks}){
  const redirectUri='https://wiki.example.test/callback',clientSecret=random();
  const config={issuer,clientId,clientSecret,redirectUri};
  const metadata={issuer,authorization_endpoint:issuer+'/oidc/authorize',token_endpoint:issuer+'/oidc/token',
    userinfo_endpoint:issuer+'/oidc/userinfo',jwks_uri:issuer+'/oidc/jwks',revocation_endpoint:issuer+'/oidc/revoke',
    response_types_supported:['code'],subject_types_supported:['public'],response_modes_supported:['query'],
    id_token_signing_alg_values_supported:['EdDSA'],grant_types_supported:['authorization_code'],
    scopes_supported:['openid'],acr_values_supported:['urn:psina:mfa'],code_challenge_methods_supported:['S256'],
    token_endpoint_auth_methods_supported:['client_secret_basic'],authorization_response_iss_parameter_supported:true,
    backchannel_logout_supported:true,backchannel_logout_session_supported:true};
  const sessions=new Map();
  let attempt,token,code;
  const client=await connect(config,async(url,{form,authorization})=>{
    if(url===issuer+'/.well-known/openid-configuration')return metadata;
    if(url===metadata.jwks_uri)return jwks;
    if(authorization!=='Basic '+Buffer.from(clientId+':'+clientSecret).toString('base64'))throw Error();
    if(url===metadata.revocation_endpoint)return;
    const challenge=createHash('sha256').update(form.get('code_verifier')).digest('base64url');
    if(url!==metadata.token_endpoint || form.get('code')!==code || form.get('redirect_uri')!==redirectUri ||
      challenge!==new URL(attempt.url).searchParams.get('code_challenge'))throw Error();
    return {id_token:token,access_token:random(),token_type:'Bearer',scope:'openid',expires_in:300};
  });
  return async r=>{
    if(r.op==='login.start'){
      attempt=await client.start();
      const query=new URL(attempt.url).searchParams;
      return Object.fromEntries(['state','nonce','code_challenge','code_challenge_method'].map(k=>[k,query.get(k)]));
    }
    if(r.op==='login.finish'){
      code=random();
      token=r.id_token;
      try{
        const url=redirectUri+'?'+new URLSearchParams({state:r.state,iss:issuer,code});
        const result=await client.finish(attempt,url);
        const session=random();
        sessions.set(session,result);
        return {session,expires_at:result.claims.exp};
      }catch{return denied;}
      finally{token=code=undefined;}
    }
    if(r.op==='login.backchannel'){
      let claims;
      try{claims=await client.verifyLogout(r.logout_token);}
      catch{return denied;}
      for(const [key,{claims:c}] of sessions){
        if(c.iss===claims.iss && c.sub===claims.sub && c.sid===claims.sid)sessions.delete(key);
      }
      return {ended:true};
    }
    const current=sessions.get(r.session);
    if(!current || current.claims.exp*1000<=Date.now())return denied;
    if(r.op==='login.me')return {iss:current.claims.iss,sub:current.claims.sub};
    if(r.op==='login.logout'){
      sessions.delete(r.session);
      await client.revoke(current.accessToken);
      return {ended:true};
    }
    return unsupported;
  };
}

function managed({installation,project,peer},cleanup){
  const dir=mkdtempSync(join(tmpdir(),'psina-probe-'));
  cleanup.push(()=>rmSync(dir,{recursive:true,force:true}));
  let next,ack;
  const access=bindAccess({installation,project,file:join(dir,'access.sqlite'),
    accepts:row=>row.local_project===project && row.local_role==='reader' && row.operation==='article.read',
    authorize:()=>true},async body=>{
    if(body.action==='snapshot')return next;
    if(body.action==='ack'){
      const {event_id,sequence,generation,results}=body;
      ack={event_id,sequence,generation,results};
      next={...next,event_id:null,pending:[]};
      return {ok:true};
    }
    // A broad upstream allow must never expand the applied local scope.
    if(body.action==='check')return {allowed:true,generation:body.generation,sequence:body.sequence,
      read:false,ttl_ms:0};
    throw Error();
  });
  cleanup.push(()=>access.close());
  return async r=>{
    if(r.op==='managed.apply'){
      if(r.peer!==peer)return denied;
      next=r.frame;
      ack=null;
      try{await access.sync();return ack??denied;}
      catch{return denied;}
    }
    if(r.op==='managed.check')return {allowed:r.peer===peer && r.installation===installation &&
      await access.check({...r.target,access_token:random()})};
    if(r.op==='managed.state'){
      const {generation,sequence,reconcile,assignments}=access.state();
      return {generation,sequence,reconcile,assignments:assignments.length};
    }
    return unsupported;
  };
}

function articles({profile,installation,project,peer},cleanup){
  const permissions=new Map();
  const key=(person,id)=>JSON.stringify([person,id]);
  const wiki=createWiki({installation,project,check:(person,item,op)=>{
    const rule=permissions.get(key(person,item.id));
    return Boolean(rule?.allow && (op==='read'||rule.open));
  }});
  cleanup.push(()=>wiki.close());
  const binding={installation,project,studio:'tide',source:'wiki'};
  let journal;
  if(profile==='events'){
    const db=new DatabaseSync(':memory:');
    cleanup.push(()=>db.close());
    journal=createJournal(db);
  }
  return async r=>{
    if(r.op==='policy'){
      permissions.set(key(r.person,r.id),{allow:r.allow,open:r.open});
      return {saved:true};
    }
    if(profile==='events'){
      if(r.op==='events.append'){
        if(r.peer!==peer)return denied;
        try{
          const {sequence,reconcile,conflict}=journal.accept(binding,[r.event]);
          return {sequence,reconcile,conflict};
        }catch{return denied;}
      }
      if(r.op==='events.list'){
        const items=journal.list(binding).map(e=>e.object_id)
          .filter(id=>permissions.get(key(r.person,id))?.allow===true);
        return {items,total:items.length};
      }
    }
    if(profile==='widget'){
      if(r.op==='widget.put'){
        try{await wiki.put(r.article);return {saved:true};}
        catch{return denied;}
      }
      if(r.op==='widget.list')return {template:'recent-items',items:await wiki.list(r.person)};
      if(r.op==='widget.open')return (await wiki.open(r.person,r.id))??denied;
    }
    return unsupported;
  };
}

export function createDriver(){
  const cleanup=[];
  let handle;
  function close(){
    handle=undefined;
    while(cleanup.length)cleanup.pop()();
  }
  async function invoke(r){
    if(r.op==='init'){
      close();
      if(r.schema_major!==1)return unsupported;
      if(r.profile==='login')handle=await login(r);
      if(r.profile==='managed')handle=managed(r,cleanup);
      if(['events','widget'].includes(r.profile))handle=articles(r,cleanup);
      return handle?{ready:true}:unsupported;
    }
    return handle?handle(r):unsupported;
  }
  return {invoke,close};
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const driver=createDriver();
  try{await serve(driver.invoke);}
  catch{process.exitCode=1;}
  finally{driver.close();}
}
