import {isDeepStrictEqual as same} from 'node:util';
import {readFileSync} from 'node:fs';
import {createHash,generateKeyPairSync,randomBytes,randomUUID,sign} from 'node:crypto';

const examples=JSON.parse(readFileSync(new URL('./examples.json',import.meta.url)));
const opaque=()=>randomBytes(32).toString('base64url');
const hex=()=>randomBytes(32).toString('hex');
const seconds=()=>Math.floor(Date.now()/1000);
const denied={error:'denied'};
function must(ok){if(!ok)throw Error('mismatch');}
function equal(a,b){must(same(a,b));}
const encode=x=>Buffer.from(JSON.stringify(x)).toString('base64url');

function scenario(profile,call){
  const setup={op:'init',schema_major:1,profile,installation:'wiki-one',project:'tide',
    subject:'anna',peer:hex()};
  const checks=[];
  const check=(name,fn)=>checks.push({name,fn});
  const send=(op,fields={})=>call({op,...fields});
  const expect=async(op,fields,result)=>equal(await send(op,fields),result);
  check('init',()=>expect('init',setup,{ready:true}));

  if(profile==='login'){
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    const jwk=publicKey.export({format:'jwk'});
    const kid=createHash('sha256').update(Buffer.from(jwk.x,'base64url')).digest('hex');
    const issuer='https://identity.example.test', audience=opaque();
    Object.assign(setup,{issuer,client_id:audience,jwks:{keys:[{...jwk,kid,alg:'EdDSA',use:'sig'}]}});
    const issued=new Set();
    let session,proof,expiry,sid;
    function signed(claims,typ='JWT'){
      const data=encode({alg:'EdDSA',typ,kid})+'.'+encode(claims);
      return data+'.'+sign(null,Buffer.from(data),privateKey).toString('base64url');
    }
    async function request(change={}){
      const start=await send('login.start');
      for(const s of [start.state,start.nonce,start.code_challenge]){
        must(typeof s==='string' && /^[A-Za-z0-9_-]{43}$/.test(s) && !issued.has(s));
        issued.add(s);
      }
      must(start.code_challenge_method==='S256');
      const iat=seconds()-2;
      const claims={iss:issuer,aud:audience,azp:audience,sub:setup.subject,sid:randomUUID(),
        nonce:start.nonce,auth_time:iat,acr:'urn:psina:mfa',amr:['pwd','otp'],iat,nbf:iat,exp:iat+300,...change};
      sid=claims.sid;
      expiry=claims.exp;
      return {state:start.state,id_token:signed(claims)};
    }
    check('positive',async()=>{
      proof=await request();
      const result=await send('login.finish',proof);
      session=result.session;
      must(typeof session==='string' && session.length>=16 && session!==proof.id_token &&
        Number.isSafeInteger(result.expires_at) && result.expires_at>seconds() && result.expires_at<=expiry);
    });
    check('identity',()=>expect('login.me',{session},{iss:issuer,sub:setup.subject}));
    check('replay',()=>expect('login.finish',proof,denied));
    check('logout',async()=>{
      await expect('login.logout',{session},{ended:true});
      await expect('login.me',{session},denied);
    });
    check('backchannel',async()=>{
      const first=await send('login.finish',await request());
      const iat=seconds()-1;
      const claims={iss:issuer,aud:audience,sub:setup.subject,sid,iat,exp:iat+300,jti:randomUUID(),
        events:{'http://schemas.openid.net/event/backchannel-logout':{}}};
      const second=await send('login.finish',await request());
      must(first.session && second.session && first.session!==second.session);
      const callback=payload=>({logout_token:signed(payload,'logout+jwt')});
      await expect('login.backchannel',callback({...claims,aud:opaque()}),denied);
      await expect('login.me',{session:first.session},{iss:issuer,sub:setup.subject});
      for(let i=0;i<2;i++)await expect('login.backchannel',callback(claims),{ended:true});
      await expect('login.me',{session:first.session},denied);
      await expect('login.me',{session:second.session},{iss:issuer,sub:setup.subject});
    });
    for(const [name,change] of Object.entries({
      audience:{aud:opaque()},party:{azp:opaque()},issuer:{iss:'https://other.example.test'},nonce:{nonce:opaque()},
      expired:{iat:seconds()-602,nbf:seconds()-602,auth_time:seconds()-602,exp:seconds()-302},mfa:{amr:['pwd']}
    }))check(name,async()=>expect('login.finish',await request(change),denied));
    check('signature',async()=>{
      const body=await request();
      const parts=body.id_token.split('.');
      parts[2]=randomBytes(64).toString('base64url');
      await expect('login.finish',{...body,id_token:parts.join('.')},denied);
    });
    check('state',async()=>expect('login.finish',{...await request(),state:opaque()},denied));
    check('recovery',async()=>must(Boolean((await send('login.finish',await request())).session)));
  }

  if(profile==='managed'){
    const {peer,installation}=setup;
    const request_id='request-1',target=examples.target;
    const frame=(sequence,generation,remove=false)=>({
      schema_version:1,installation,event_id:randomUUID(),generation,sequence,snapshot:true,
      mode:'managed',pilot:[],inventory_id:null,
      pending:[{request_id,version:sequence,...(remove?{action:'revoke'}:{action:'apply',removal:false})}],
      assignments:remove?[]:[{...target,request_id,version:sequence,
        local_project:'tide',local_role:'reader',expires_at:new Date(Date.now()+3600000).toISOString()}]
    });
    const grant=frame(1,1),remove=frame(2,2,true),snapshot=frame(4,4);
    const receipt=f=>({event_id:f.event_id,sequence:f.sequence,generation:f.generation,
      results:[{request_id,version:f.sequence,outcome:f.assignments.length?'confirmed':'revoked'}]});
    const apply=f=>expect('managed.apply',{peer,frame:f},receipt(f));
    const read=(allowed,override={})=>expect('managed.check',{peer,installation,target,...override},{allowed});
    check('installation',async()=>{
      await expect('managed.apply',{peer:hex(),frame:grant},denied);
      await expect('managed.apply',{peer,frame:{...grant,installation:'wiki-two'}},denied);
      await read(false);
    });
    check('ack',async()=>{await apply(grant);await read(true);});
    check('repeat',async()=>{await apply(grant);await read(true);});
    check('conflict',async()=>{
      const changed=structuredClone(grant);
      changed.assignments[0].object_id='other';
      await expect('managed.apply',{peer,frame:changed},denied);
      await read(false,{target:{...target,object_id:'other'}});
      await apply(grant);
      await read(true);
    });
    check('scope',async()=>{
      await read(false,{peer:hex()});
      await read(false,{installation:'wiki-two'});
      await read(false,{target:examples.denied_target});
      for(const change of [{object_id:'other'},{principal_id:'ilya'},{local_id:'ilya'},
        {object_type:'project'},{operation:'article.write'}])await read(false,{target:{...target,...change}});
      await read(true);
    });
    check('revoke',async()=>{await apply(remove);await read(false);});
    check('generation',async()=>{
      await expect('managed.apply',{peer,frame:frame(3,1)},denied);
      await read(false);
    });
    check('reconcile',async()=>{
      await apply(snapshot);
      await read(true);
      await expect('managed.state',{}, {generation:4,sequence:4,reconcile:false,assignments:1});
    });
  }

  const person=setup.subject;
  const policy=(id,allow,open=allow)=>expect('policy',{person,id,allow,open},{saved:true});
  if(profile==='events'){
    const event={...examples.event,occurred_at:new Date().toISOString()};
    const append=(e,response,peer=setup.peer)=>expect('events.append',{peer,event:e},response);
    const accepted=sequence=>({sequence,reconcile:false,conflict:false});
    const visible=items=>expect('events.list',{person},{items,total:items.length});
    const first=[event.object_id];
    check('binding',async()=>{
      await policy('intro',true);
      await append({...event,installation_id:'wiki-two'},denied);
      await append({...event,project_id:'north'},denied);
      await append({...event,title:'untrusted'},denied);
      await append(event,denied,hex());
      await visible([]);
    });
    check('append',async()=>{await append(event,accepted(1));await visible(first);});
    check('deduplicate',async()=>{await append(event,accepted(1));await visible(first);});
    check('visibility',async()=>{
      await expect('events.list',{person:'ilya'},{items:[],total:0});
      await policy('intro',false);
      await visible([]);
      await policy('intro',true);
      await visible(first);
    });
    check('delete',async()=>{
      await append({...event,event_id:'delete-2',sequence:2,object_version:2,kind:'article.deleted'},accepted(2));
      await append(event,accepted(2));
      await append({...event,event_id:'old-3',sequence:3},accepted(3));
      await visible([]);
    });
    check('gap',async()=>{
      await append({...event,event_id:'new-4',sequence:4,object_version:3},accepted(4));
      await visible(first);
      await append({...event,event_id:'gap-6',sequence:6,object_version:4},
        {sequence:4,reconcile:true,conflict:false});
      await visible([]);
    });
    check('conflict',async()=>{
      await expect('init',setup,{ready:true});
      await append(event,accepted(1));
      await append({...event,object_id:'changed'},{sequence:1,reconcile:true,conflict:true});
      await visible([]);
    });
  }
  if(profile==='widget'){
    const {template,items:[item]}=examples.widget;
    const hidden={id:'hidden',title:'not-visible-'+opaque()};
    const list=items=>expect('widget.list',{person},{template,items});
    const put=article=>expect('widget.put',{article},{saved:true});
    const open=result=>expect('widget.open',{person,id:item.id},result);
    check('template',async()=>{
      await put(item);
      await policy(item.id,true);
      await list([item]);
      await open(item);
    });
    check('privacy',async()=>{
      await put(hidden);
      await list([item]);
      await expect('widget.open',{person,id:hidden.id},denied);
      await expect('widget.list',{person:'ilya'},{template,items:[]});
    });
    check('fields',async()=>{
      await policy('unsafe',true);
      for(const article of [{...examples.rejected_widget.items[0],id:'unsafe'},
        {id:'unsafe',title:'text',url:'https://example.invalid/'}]){
        const reply=await send('widget.put',{article});
        must(same(reply,denied) || same(reply,{saved:true}));
        await list([item]);
        await expect('widget.open',{person,id:article.id},denied);
      }
    });
    check('recheck',async()=>{
      await policy(item.id,true,false);
      await list([item]);
      await open(denied);
      await policy(item.id,false);
      await list([]);
      await open(denied);
      await policy(item.id,true);
      await open(item);
    });
  }
  return checks;
}

export const profiles=Object.freeze(['login','managed','events','widget']);
export async function run({declared,required=declared,invoke}){
  for(const list of [declared,required])must(Array.isArray(list) && list.length &&
    new Set(list).size===list.length && list.every(v=>profiles.includes(v)));
  const report={schema_major:1,declared,required,passed:[],failed:[],missing:[],
    not_applicable:[],checks:[],unverified:[],ok:false};
  for(const profile of profiles){
    if(!declared.includes(profile) && !required.includes(profile)){
      report.not_applicable.push(profile);
      continue;
    }
    let status=declared.includes(profile)?'passed':'missing';
    const checks=scenario(profile,async request=>{
      let response;
      try{response=await invoke(structuredClone(request));}
      catch{throw Error('unsupported');}
      if(response===undefined || response?.error==='unsupported')throw Error('unsupported');
      return response;
    });
    for(const {name,fn} of checks){
      const id=profile+'.'+name;
      if(status!=='passed'){
        report.unverified.push(id);
        continue;
      }
      try{await fn();}
      catch(error){status=error.message==='unsupported'?'missing':'failed';}
      report.checks.push({id,status});
      if(status==='missing')report.unverified.push(id);
    }
    report[status].push(profile);
  }
  report.ok=!report.failed.length && !report.missing.length && !report.unverified.length;
  return report;
}
