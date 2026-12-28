// T212. No automatic redirect following or shared cookie jar. A failed
// assertion must never include a Location header, cookie or raw payload.
import {randomBytes} from 'node:crypto';
import {exchange} from '../../scripts/account-lab.mjs';

const provider='oidc-psina';
const callback='/_synapse/client/oidc/callback';
const check=(ok,stage)=>{if(!ok)throw Error('synapse_oidc_'+stage);};
const redirect=r=>[302,303].includes(r.status) && !!r.headers.location;
const opaque=value=>/^[A-Za-z0-9_-]{43}$/.test(value??'');

async function get(ctx,url,cookie){
  try{
    return await exchange(url,ctx.lab.ca,'GET',cookie?{Cookie:cookie}:{});
  }catch{throw Error('synapse_oidc_transport');}
}
function parse(raw){
  try{return JSON.parse(raw);}
  catch{throw Error('synapse_oidc_json');}
}
function location(response,origin){
  check(redirect(response),'redirect');
  let url;
  try{url=new URL(response.headers.location,origin);}
  catch{throw Error('synapse_oidc_location');}
  check(url.origin===origin && !url.hash && !url.username && !url.password,'origin');
  return url;
}

async function matrix(ctx){
  const response=await get(ctx,ctx.origin+'/_matrix/client/v3/login');
  check(response.status===200,'flows');
  const flows=parse(response.raw)?.flows;
  check(Array.isArray(flows),'flow_list');
  const sso=flows.find(f=>f?.type==='m.login.sso');
  check(sso?.identity_providers?.some(p=>p.id===provider),'provider');
  check(flows.some(f=>f.type==='m.login.token'),'token_flow');
  return {sso:true,token:true,psina:true,password:flows.some(f=>f.type==='m.login.password')};
}

async function start(ctx,element){
  const {origin,lab,pair}=ctx;
  const initial=origin+'/_matrix/client/v3/login/sso/redirect/'+provider+
    '?redirectUrl='+encodeURIComponent(element+'/');
  const response=await get(ctx,initial);
  const request=location(response,lab.base);
  const params=request.searchParams;
  check(request.pathname==='/oidc/authorize','issuer');
  check(new Set(params.keys()).size===params.size,'duplicate_parameter');
  check(params.get('client_id')===pair.client_id && params.get('redirect_uri')===origin+callback,'client');
  check(params.get('response_type')==='code' && params.get('scope')==='openid' &&
    params.get('max_age')==='300','profile');
  const state=params.get('state'),nonce=params.get('nonce'),challenge=params.get('code_challenge');
  for(const field of [state,nonce])check(/^[A-Za-z0-9._~-]{16,256}$/.test(field??''),'binding');
  check(state!==nonce && params.get('code_challenge_method')==='S256' && opaque(challenge),'pkce');
  const cookies=[];
  for(const name of ['oidc_session','oidc_session_no_samesite']){
    const matches=(response.headers['set-cookie']??[]).filter(c=>c.startsWith(name+'='));
    check(matches.length===1,'cookie_count');
    const [pair,...attrs]=matches[0].split(/;\s*/);
    const flags=attrs.map(v=>v.toLowerCase());
    check(pair.length>name.length+1 && flags.includes('secure') && flags.includes('httponly') &&
      flags.includes('path=/_synapse/client/oidc') && !flags.some(v=>v.startsWith('domain=')) &&
      (name!=='oidc_session'||flags.includes('samesite=none')),'cookie_flags');
    cookies.push(pair);
  }
  return {request,state,nonce,challenge,cookie:cookies.join('; ')};
}

// Real blocked accounts can be sent to interactive sign-in, while a live
// session with no membership receives access_denied. Neither issues a code.
export async function denied(ctx,element,person){
  const {request}=await start(ctx,element);
  const response=await get(ctx,request,person.client.cookie);
  const status=response.status;
  if([400,403].includes(status)){
    const reason=status===403?'access_denied':'invalid_request';
    check(!response.headers.location && parse(response.raw)?.error===reason,'denial');
    return {status,reason};
  }
  if(status===200 && !person.client.cookie){
    check(!response.headers.location && response.raw.includes('/oidc/resume.js'),'resume');
    // Follow the issuer's same-origin resume step, with no account cookie.
    request.pathname='/oidc/continue';
    const next=await get(ctx,request);
    const target=location(next,ctx.lab.base);
    check(target.pathname==='/account' && target.searchParams.size===1 && target.searchParams.has('oidc'),'resume_login');
    return {status:next.status,reason:'login_required'};
  }
  const target=location(response,ctx.lab.base);
  check(target.pathname==='/account' && target.searchParams.size===1 && target.searchParams.has('oidc'),'login_required');
  return {status,reason:'login_required'};
}

async function badRequest(ctx,attempt,field,value){
  const request=new URL(attempt.request);
  request.searchParams.set(field,value);
  const response=await get(ctx,request,ctx.people.anna.client.cookie);
  check(response.status===400 && !response.headers.location &&
    parse(response.raw)?.error==='invalid_request',field);
  return response.status;
}

async function badCallback(ctx,url,cookie,reason){
  const response=await get(ctx,url,cookie);
  check(response.status===400 && !response.headers.location && !response.raw.includes('loginToken=') &&
    response.raw.includes('<p>'+reason+'</p>'),reason);
  return response.status;
}

export async function protocol(ctx,element){
  const {lab,people,origin,pair}=ctx;
  const flows=await matrix(ctx);
  const a=await start(ctx,element), b=await start(ctx,element);
  for(const field of ['state','nonce','challenge','cookie'])check(a[field]!==b[field],'reuse_'+field);
  const count=async()=>{
    const result=await lab.db.migrator.query(
      'SELECT count(*) AS n FROM psina.oidc_grants WHERE client_id=$1',[pair.client_id]);
    return result.rows[0].n;
  };
  const before=await count();
  const wrongRedirect=await badRequest(ctx,a,'redirect_uri',origin+callback+'/other');
  const wrongClient=await badRequest(ctx,a,'client_id',ctx.linkPair.client_id);
  const other=await denied(ctx,element,people.other);
  check(other.status===403,'other');
  const response=await get(ctx,a.request,people.anna.client.cookie);
  const returned=location(response,origin);
  const params=returned.searchParams;
  check(returned.pathname===callback && params.size===3 && params.get('state')===a.state &&
    params.get('iss')===lab.base && opaque(params.get('code')),'code');
  const noCookie=await badCallback(ctx,returned,undefined,'missing_session');
  const mixed=new URL(returned);
  mixed.searchParams.set('state',b.state);
  const wrongState=await badCallback(ctx,mixed,a.cookie,'mismatching_session');
  // Session B and its own state match, but code A is bound to verifier A.
  const wrongVerifier=await badCallback(ctx,mixed,b.cookie,'invalid_grant');
  const invalid=new URL(returned);
  invalid.searchParams.set('code',randomBytes(32).toString('base64url'));
  const invalidCode=await badCallback(ctx,invalid,a.cookie,'invalid_grant');
  check(await count()===before,'unexpected_grant');
  return {flows,oidc:{state:true,nonce:true,pkce:'S256',issuer:true,callback:true,
    client:true,maxAge:300,secureHttpOnly:true},
    denials:{wrongRedirect,wrongClient,other,noCookie,wrongState,wrongVerifier,invalidCode,noNewGrant:true}};
}
