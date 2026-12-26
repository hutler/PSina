// A04. All user data, TLS keys and databases are disposable. Log decisions only.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {exchange,totp} from './account-lab.mjs';
import {begin,enroll,withExternal} from './external-setup.mjs';
import {createClient} from '../examples/oidc/client.mjs';

const secret=()=>randomBytes(32).toString('base64url');
const ok=async response=>{
  const r=await response;
  assert.equal(r.status,200);
  return r.body;
};
const denied=async response=>assert.equal((await response).status,403);

await withExternal(async lab=>{
  const {client,owner,person,base,ca,alpha,beta,db,command}=lab;
  const sql=(q,args)=>db.migrator.query(q,args);
  const external=(...args)=>command('external',...args);
  async function apply(...args){
    await ok(owner.client.post('external-approve',{args}));
    assert(external(...args).applied);
    assert.throws(()=>external(...args),'owner approval is single use');
  }
  async function attempt(c,p,purpose='login'){
    const {state,flow,callback,url}=await begin(lab,c,p,purpose);
    const headers={Cookie:[flow,c.cookie].filter(Boolean).join('; ')};
    const receive=(uri=callback,cookie=flow)=>exchange(uri,ca,'GET',{Cookie:cookie});
    return {
      state,callback,url,flow,receive,
      review:()=>c.post('external-review',{state},headers),
      finish:(confirm=true)=>c.post('external-finish',{state,confirm},headers)
    };
  }
  async function verified(c,p,purpose){
    const a=await attempt(c,p,purpose);
    const r=await a.receive();
    assert.ok(r.status===303 && r.headers.location==='/account?external='+a.state,'verified callback');
    return a;
  }
  async function ready(c,p,purpose='login'){
    const a=await verified(c,p,purpose);
    const review=await ok(a.review());
    assert.equal(review.provider,p.config.id);
    assert.equal(review.purpose,purpose);
    return a;
  }
  async function signIn(p){
    const c=client();
    const a=await ready(c,p);
    await ok(a.finish());
    assert.equal((await ok(c.post('sessions'))).login,person.login);
    return c;
  }
  const link=async(c,p)=>ok((await ready(c,p,'link')).finish());
  const refused=async response=>assert.equal((await response).headers.location,'/account?external=denied');
  const a=await attempt(person.client,alpha,'link');
  const mismatch=new URL(a.callback);
  mismatch.searchParams.set('iss',beta.config.issuer);
  await refused(a.receive(mismatch));
  const other=new URL(a.callback);
  other.pathname='/external/callback/beta';
  await refused(a.receive(other));
  await refused(a.receive(a.callback,''));
  await denied(a.review());
  await denied(client().post('external-start',{provider:'alpha',purpose:'link'}));
  await denied(person.client.post('external-approve',{args:['disable','alpha']}));
  const path=join(db.root,'alpha.json');
  const pinned=readFileSync(path);
  writeFileSync(path,JSON.stringify({...alpha.config,token_endpoint:beta.config.token_endpoint}));
  await denied(client().post('external-start',{provider:'alpha',purpose:'login'}));
  writeFileSync(path,pinned);
  assert.ok((await a.receive()).headers.location==='/account?external='+a.state);
  await refused(a.receive());
  await denied(a.finish()); // must review both sides first
  const side=await ok(a.review());
  assert.equal(side.login,person.login);
  assert.equal(side.subject,'Person');
  await denied(owner.client.post('external-finish',{state:a.state,confirm:true},{Cookie:a.flow+'; '+owner.client.cookie}));
  await ok(a.finish());
  await denied(a.finish());
  const list=await ok(client().post('external-list'));
  assert.equal(list.providers.length,2);
  for(const p of [alpha,beta]){
    const value=readFileSync(p.config.secret_file,'utf8').trim();
    assert(value && !JSON.stringify([list,a.url,side,lab.logs()]).includes(value));
  }
  console.log(JSON.stringify({T041:true,issuers:2,mixupDenied:true,pinned:true,oneUse:true}));

  alpha.setUser({sub:'person',email:'fixture@example.test'});
  await denied((await verified(client(),alpha)).review());
  alpha.setUser({sub:'Person',email:'new@example.test'});
  const first=await signIn(alpha);
  const otherPerson=await enroll(lab,owner,'other');
  const conflict=await ready(otherPerson.client,alpha,'link');
  await denied(conflict.finish());
  alpha.setUser({sub:'person',email:'new@example.test'});
  await link(otherPerson.client,alpha);
  const lower=client();
  await ok((await ready(lower,alpha)).finish());
  assert.equal((await ok(lower.post('sessions'))).login,'other');
  alpha.setUser({sub:'Person',email:'new@example.test'});
  const third=await enroll(lab,owner,'third');
  beta.setUser({sub:'shared'});
  const contenders=await Promise.all([otherPerson,third].map(u=>ready(u.client,beta,'link')));
  const decisions=await Promise.all(contenders.map(t=>t.finish()));
  assert.deepEqual(decisions.map(r=>r.status).sort(),[200,403]);
  assert.equal((await sql("SELECT * FROM psina.external_links WHERE id='beta' AND subject='shared'")).rowCount,1);
  beta.setUser({sub:'Person'});
  await link(person.client,beta);
  assert.equal((await ok(person.client.post('sessions'))).linked.length,2);
  console.log(JSON.stringify({T042:true,sameMailDenied:true,caseDistinct:true,changedMail:true,raceWinners:1}));

  const reg=command('oidc-client','web','https://127.0.0.1:8443/callback','https://127.0.0.1:8443/logout');
  const rp=await createClient({issuer:base,clientId:reg.client_id,clientSecret:reg.client_secret,ca,
    redirectUri:'https://127.0.0.1:8443/callback'});
  async function product(c){
    const start=await rp.start();
    const r=await exchange(start.url,ca,'GET',{Cookie:c.cookie});
    assert.ok(r.status===303 && r.headers.location.startsWith('https://127.0.0.1:8443/callback?'));
    const result=await rp.finish(start,r.headers.location);
    assert.equal(result.claims.sub,person.id);
    assert(!('email' in result.claims || 'upstream' in result.claims));
    return result;
  }
  const localGrant=await product(person.client);
  const old=await product(first);
  assert.deepEqual(old.claims.amr,['federated','mfa']);
  await sql("INSERT INTO psina.installations(id,studio_id,product,adapter_version,credential_ref,status) VALUES('art','tide','lode','lab','lab-ref','active')");
  await sql("INSERT INTO psina.links(id,studio_id,principal_id,installation_id,local_id,status) VALUES('history','tide',$1,'art','archive','active')",[person.id]);
  const history=async()=>(await sql("SELECT * FROM psina.links WHERE id='history'")).rows[0];
  const before=await history();
  const team=async(q,args)=>assert(Object.values((await db.app.query('SELECT psina.'+q,args)).rows[0])[0]);
  await team("create_project($1,'tide','Tide')",[owner.id]);
  for(const name of ['env','qa']){
    await team("create_team($1,'tide',$2,$2)",[owner.id,name]);
    await team("add_team_member($1,$2,$3,NULL)",[owner.id,name,person.id]);
  }
  await team("create_team($1,'tide','empty','Empty')",[owner.id]);
  await apply('policy','empty','mfa','beta');
  assert.deepEqual(external('preview','*','mfa','local,alpha').conflicting_teams,['empty']);
  const changing=await ready(client(),beta);
  await apply('policy','*','single','local,alpha,beta');
  beta.setUser({sub:'Person',mfa:false});
  const weak=await signIn(beta);
  await denied(weak.post('external-start',{provider:'alpha',purpose:'link'}));
  beta.setUser({sub:'Person'});
  await apply('policy','env','mfa','alpha');
  await denied(weak.post('sessions'));
  await denied(changing.finish());
  await denied(person.client.post('sessions'));
  await assert.rejects(rp.userinfo(localGrant.accessToken));
  const conflictArgs=['policy','qa','single','beta'];
  assert.deepEqual(external('preview',...conflictArgs.slice(1)).stranded,['person']);
  await ok(owner.client.post('external-approve',{args:conflictArgs}));
  assert.throws(()=>external(...conflictArgs));
  assert.equal((await sql("SELECT * FROM psina.login_rules WHERE scope='qa'")).rowCount,0);
  // Simulate an inconsistent imported rule. Runtime must still deny access.
  await sql("INSERT INTO psina.login_rules VALUES('qa',ARRAY['beta'],false)");
  await denied(first.post('sessions'));
  await assert.rejects(rp.userinfo(old.accessToken));
  await sql("DELETE FROM psina.login_rules WHERE scope='qa'");
  assert.deepEqual(external('report','alpha').stranded,['person']);
  await ok(owner.client.post('external-approve',{args:['disable','alpha']}));
  assert.throws(()=>external('disable','alpha'));
  await denied(first.post('unlink',{provider:'alpha'}));
  alpha.setUser({sub:'Person',mfa:false});
  await denied((await ready(client(),alpha)).finish());
  alpha.setUser({sub:'Person',authTime:Math.floor(Date.now()/1000)-310});
  await refused((await attempt(client(),alpha)).receive());
  alpha.setUser({sub:'Person'});
  const stale=await signIn(alpha);
  const staleGrant=await product(stale);
  const age=async seconds=>sql("UPDATE psina.sessions SET external_auth=clock_timestamp()-make_interval(secs=>$2) WHERE id=(SELECT session_id FROM psina.oidc_grants WHERE sid=$1)",[staleGrant.claims.sid,seconds]);
  await age(28770);
  await ok(stale.post('sessions'));
  const limited=await product(stale);
  assert(limited.claims.exp<=limited.claims.auth_time+28800);
  await age(28800);
  await denied(stale.post('sessions'));
  await assert.rejects(rp.userinfo(staleGrant.accessToken));
  const expired=await signIn(alpha);
  await sql("UPDATE psina.sessions SET external_auth=clock_timestamp()-interval '8 hours 1 second' WHERE id=$1",
    [(await ok(expired.post('sessions'))).devices.find(d=>d.current).id]);
  await denied(expired.post('sessions'));
  await denied(stale.post('reauth',{code:person.codes[0]}));
  const unavailable=await attempt(client(),alpha);
  await alpha.stop();
  await refused(unavailable.receive());
  const passwordLogin=()=>client().post('login',{login:person.login,password:person.password,code:person.codes[1]});
  await denied(passwordLogin());
  assert(command('identify',person.login,'in_person').verified);
  const {token}=await ok(owner.client.post('approve',{login:person.login}));
  const reset={studio:'tide',login:person.login,token};
  const {seed,challenge}=await ok(client().post('setup',reset));
  await denied(client().post('recover',{...reset,password:secret(),challenge,code:totp(seed)}));
  await denied(passwordLogin());
  assert.equal((await rp.userinfo(old.accessToken)).sub,person.id);
  console.log(JSON.stringify({T043:true,intersection:true,mfaMax:true,changedBeforeCommit:true,deadlineSeconds:28800,offlineBypass:false}));

  await apply('policy','env','mfa','alpha,beta');
  const next=await signIn(beta);
  const fresh=await product(next);
  assert.equal(fresh.claims.sub,old.claims.sub);
  assert.deepEqual(external('report','alpha').stranded,[]);
  await apply('disable','alpha');
  await denied(first.post('sessions'));
  await assert.rejects(rp.userinfo(old.accessToken));
  await denied(next.post('unlink',{provider:'beta'}));
  await denied(passwordLogin());
  assert.equal((await rp.userinfo(fresh.accessToken)).sub,localGrant.claims.sub);
  assert.deepEqual(await history(),before);
  const revoked=await sql("SELECT 1 FROM psina.oidc_grants g JOIN psina.logout_queue USING(sid) WHERE sid=$1 AND revoked_at IS NOT NULL",[old.claims.sid]);
  assert.equal(revoked.rowCount,1);
  await ok(next.post('unlink',{provider:'alpha'}));
  await beta.stop();
  const emergency={studio:'emergency',login:'emergency',token:command('emergency-setup').token};
  const setup=await ok(client().post('setup',emergency));
  const password=secret();
  await ok(client().post('emergency-enroll',{...emergency,password,challenge:setup.challenge,code:totp(setup.seed)}));
  const rescue=await ok(client().post('emergency',{login:owner.login,password,code:totp(setup.seed,1)}));
  assert(rescue.token);
  const ticket={studio:'tide',login:owner.login,token:rescue.token};
  const recovery=await ok(client().post('setup',ticket));
  const replacement=secret();
  const result=await ok(client().post('recover',{...ticket,password:replacement,challenge:recovery.challenge,code:totp(recovery.seed)}));
  const back=client();
  await ok(back.post('login',{login:owner.login,password:replacement,code:result.codes[0]}));
  assert((await ok(back.post('sessions'))).owner);
  const events=(await sql("SELECT id,action FROM psina.auth_events WHERE action IN ('external.disable','emergency_login','external.link','unlink') ORDER BY happened_at")).rows;
  assert(events.some(e=>e.action==='external.disable') && events.some(e=>e.action==='emergency_login'));
  for(const p of [alpha,beta]) assert(!lab.logs().includes(readFileSync(p.config.secret_file,'utf8').trim()));
  console.log(JSON.stringify({A04:true,T044:true,stableSub:true,history:true,oldRevoked:true,newPreserved:true,emergency:true,events}));
});
