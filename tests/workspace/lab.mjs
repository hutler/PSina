// Real issuer, real registry and three isolated HTTPS relying parties. Only
// the product UI and its adapter projection are simulated, as in A17.
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {createServer} from 'node:net';
import {join} from 'node:path';
import {createClient} from '../../examples/oidc/client.mjs';
import {access} from '../../scripts/access-lab.mjs';
import {exchange,totp,withAccounts} from '../../scripts/account-lab.mjs';
import {api} from '../../scripts/api-lab.mjs';
import {enroll} from '../../scripts/external-setup.mjs';
import {peer} from '../../scripts/mtls.mjs';
import {startWorkspace} from '../../workspace/server.mjs';
import {grantArticle} from '../extensions/lifecycle.mjs';
import {publisher} from '../extensions/signature.mjs';
import {withProbe} from '../extensions/trust.mjs';

const key=()=>({idempotency_key:randomUUID()});
const secret=()=>randomBytes(32).toString('base64url');
const path=(site,op)=>'extensions/installations/'+site+'/'+op;

async function setup(lab){
  const owner=await enroll(lab,null,'owner');
  const people={owner};
  for(const name of ['admin','lead','anna','ilya','newstaff'])people[name]=await enroll(lab,owner,name);
  const {admin,lead,anna,ilya}=people;
  const change=async(sql,...args)=>{
    const {rows:[row]}=await lab.db.app.query('SELECT psina.'+sql+' AS ok',args);
    assert.ok(row.ok,sql);
  };
  for(const [project,name,team,members] of [
    ['tide','Tide','env',[admin,anna,ilya]],['north','North','polar',[anna]]
  ]){
    await change('create_project($1,$2,$3)',owner.id,project,name);
    await change('create_team($1,$2,$3,$4)',owner.id,project,team,name+' team');
    for(const member of members)await change(
      "add_team_member($1,$2,$3,clock_timestamp()+interval '2 days')",owner.id,team,member.id);
  }
  await change("change_project_owner($1,'tide',$2,'transfer',1)",owner.id,lead.id);
  lab.command('extension-admin',admin.id,'enable');
  const author=publisher(lab);
  author.pin();
  for(const name of ['wiki','login']){
    const digest=author.stage(author.envelope(readFileSync('schemas/extensions/'+name+'.json')));
    await api(lab,admin)('extensions/types',{digest,...key()});
  }
  return people;
}

async function withSite(ctx,installation,project,audience,ip,certificate,fn){
  const {lab,people}=ctx;
  const channel=certificate?peer(lab,certificate):null;
  const product=channel?'studio.wiki':'studio.chat';
  const lead=project==='tide'?people.lead:people.owner;
  const requests=new Map(),visitors=[];
  let rp;
  async function browser(req,res,origin){
    const url=new URL(req.url,origin);
    assert.equal(url.origin,origin);
    assert.ok(!req.headers.cookie?.includes('__Host-psina='));
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    if(url.pathname==='/'){
      const start=await rp.start();
      requests.set(start.state,start);
      res.setHeader('Set-Cookie','__Host-visit='+start.state+'; Secure; HttpOnly; SameSite=Lax; Path=/');
      return res.writeHead(303,{location:start.url}).end();
    }
    if(url.pathname==='/callback'){
      const state=url.searchParams.get('state');
      const start=requests.get(state);
      requests.delete(state);
      assert.ok(start && req.headers.cookie?.split('; ').includes('__Host-visit='+state));
      const session=await rp.finish(start,url.href);
      assert.equal((await rp.userinfo(session.accessToken)).sub,session.claims.sub);
      visitors.push(session.claims.sub);
      return res.writeHead(200,{'content-type':'text/plain'}).end('Product session verified');
    }
    return res.writeHead(404).end();
  }
  return withProbe(lab,{installation,product,ip,adapter_fingerprint:channel?.fingerprint??null,browser},async probe=>{
    const pair=await probe.prepare();
    const redirectUri=probe.config.redirect_uri;
    rp=await createClient({issuer:lab.base,ca:lab.ca,clientId:pair.client_id,clientSecret:pair.client_secret,redirectUri});
    const admin=api(lab,people.admin);
    const permissions=channel?['article.read']:[];
    const targets=channel?[{object_type:'article',object_id:'readme',operation:'article.read',local_role:'reader'}]:[];
    await admin('extensions/installations',{installation,project,owner:people.admin.id,local_project:'p0',
      audience,targets,...key()});
    async function wire(action,data={},expected=200){
      const result=await channel.post(installation,{action,schema_version:1,...data});
      assert.equal(result.status,expected,action);
      return result.body;
    }
    async function sync(){
      for(let i=0;i<6;i++){
        const plan=await wire('snapshot');
        if(plan.event_id===null)return plan;
        const {event_id,sequence,generation}=plan;
        const results=plan.pending.map(({request_id,version,action})=>
          ({request_id,version,outcome:action==='apply'?'confirmed':'revoked'}));
        assert.ok((await wire('ack',{event_id,sequence,generation,results})).ok);
      }
      throw Error('adapter_convergence');
    }
    if(channel)assert.ok((await wire('probe')).ok);
    const status=async()=>(await admin(path(installation,'status'),{})).data;
    async function approve(body){
      const {state,expected_version,audience,permissions,plan_digest}=body;
      return (await api(lab,lead)(path(installation,'apply'),
        {state,expected_version,audience,permissions,plan_digest,...key()})).data;
    }
    async function transition(state,options={}){
      const current=await status();
      const plan={state,expected_version:current.version,audience:current.audience,permissions,...options};
      const {data}=await admin(path(installation,'plan'),plan);
      const body={...plan,plan_digest:data.plan_digest,...key()};
      const reply=await admin(path(installation,'apply'),body,data.approval_required?202:200);
      const result=data.approval_required?await approve(body):reply.data;
      assert.equal(result.state,state);
      return result;
    }
    await transition('verified');
    await transition('active');
    if(channel)await sync();
    async function login(actor=people.anna,expected=303){
      const start=await rp.start();
      const response=await exchange(start.url,lab.ca,'GET',{Cookie:actor.client.cookie});
      if(expected!==303){
        assert.equal(response.status,expected);
        assert.ok(!response.headers.location);
        return;
      }
      assert.ok([302,303].includes(response.status) && response.headers.location.startsWith(redirectUri+'?'));
      const result=await rp.finish(start,response.headers.location);
      assert.equal((await rp.userinfo(result.accessToken)).sub,actor.id);
      return result.accessToken;
    }
    const result=await fn({installation,probe,visitors,status,approve,transition,login,sync,wire,rp,
      origin:probe.origin,clientSecret:pair.client_secret});
    assert.equal(probe.state.unexpected,0);
    return result;
  });
}

async function portal(lab){
  const host='127.0.0.1';
  const listener=createServer();
  listener.listen(0,host);
  await once(listener,'listening');
  const origin='https://localhost:'+listener.address().port;
  await new Promise(resolve=>listener.close(resolve));
  const pair=lab.command('oidc-client','workspace',origin+'/callback',origin+'/backchannel');
  const tls=key=>readFileSync(join(lab.db.root,'tls',key+'.pem'));
  const options={host,origin,issuer:lab.base,ca:lab.ca,cert:tls('cert'),key:tls('key'),
    clientId:pair.client_id,clientSecret:pair.client_secret};
  let server;
  return {origin,secret:pair.client_secret,
    async start(activity){assert.ok(!server);server=await startWorkspace({...options,activity});},
    async stop(){if(server)await server.close();server=null;}};
}

// Prove that pausing the BFF does not change ordinary PSina authorizations
// or the separate recovery path. No workspace credentials are used here.
export async function independent({lab,people,second,portal}){
  await portal.stop();
  await assert.rejects(exchange(portal.origin+'/',lab.ca,'GET'),e=>e.code==='ECONNREFUSED');
  const {owner,lead,admin,anna,newstaff}=people;
  const issued=await grantArticle({lab,owner:lead,product:admin,artist:anna,north:newstaff},second);
  const {requests}=await access(lead,'matrix',{project:'tide',subject:anna.id});
  const request=requests.find(r=>r.installation_id===second.installation && r.status==='confirmed');
  assert.ok(request && request.lead_id===lead.id && request.owner_id===admin.id);
  const revoked=await access(lead,'revoke',{id:request.id,expected:request.version});
  assert.equal(revoked.status,'revoking');
  assert.equal((await issued.check(await second.sync())).allowed,false);
  const ok=async(action,body,client=lab.client())=>{
    const response=await client.post(action,body);
    assert.equal(response.status,200,action);
    return response.body;
  };
  const emergency={studio:'emergency',login:'emergency',token:lab.command('emergency-setup').token};
  const setup=await ok('setup',emergency);
  const password=secret();
  await ok('emergency-enroll',{...emergency,password,challenge:setup.challenge,code:totp(setup.seed)});
  const rescue=await ok('emergency',{login:owner.login,password,code:totp(setup.seed,1)});
  const ticket={studio:'tide',login:owner.login,token:rescue.token};
  const replacement=await ok('setup',ticket),backup=secret();
  const result=await ok('recover',{...ticket,password:backup,challenge:replacement.challenge,code:totp(replacement.seed)});
  const account=lab.client();
  await ok('login',{login:owner.login,password:backup,code:result.codes[0]},account);
  assert.ok((await ok('sessions',{},account)).owner);
  await portal.start();
}

export async function withWorkspace(fn){
  return withAccounts(async lab=>{
    const ctx={lab,people:await setup(lab),portal:await portal(lab)};
    return withSite(ctx,'wiki-one','tide','leads','127.0.0.2','a',first=>
      withSite(ctx,'wiki-two','tide','team','127.0.0.3','b',second=>
        withSite(ctx,'north-chat','north','team','127.0.0.3',null,async north=>{
          await ctx.portal.start();
          try{return await fn({...ctx,first,second,north});}
          finally{await ctx.portal.stop();}
        })));
  },{oidc:true,adapters:true,stablePorts:true});
}
