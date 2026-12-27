// Real browser APIs, issuer, OIDC, mTLS and registry. The three RP endpoints
// are the isolated A18 fixtures. Database queries are independent witnesses.
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {exchange} from '../../account-lab.mjs';
import {api} from '../../api-lab.mjs';
import {access} from '../../access-lab.mjs';
import {transaction} from '../../operations/operator.mjs';
import {tableData} from '../../operations/backup.mjs';
import {createClient} from '../../../examples/oidc/client.mjs';
import {grantArticle} from '../../../tests/extensions/lifecycle.mjs';
import {withWorkspace} from '../../../tests/workspace/lab.mjs';

async function witness(db){
  const tables=['service_types','service_revisions','service_operations','extension_publishers',
    'extension_trust','extension_installations','extension_history','extension_outbox',
    'extension_receipts','workspace_layouts','workspace_clients','workspace_preferences','workspace_receipts'];
  const state=await transaction(db,()=>tableData(db,tables.map(name=>({name,kind:'r'}))),true);
  // Trust evidence includes certificates. Keep comparisons local.
  for(const name of tables)assert.notEqual(state[name],'[]',name);
  const receipts=await db.query(`SELECT
    (SELECT count(*)::int FROM psina.workspace_receipts) AS personal,
    (SELECT count(*)::int FROM psina.extension_receipts) AS registry,
    (SELECT count(*)::int FROM psina.extension_outbox) AS queued,
    NOT EXISTS (SELECT FROM (SELECT request_id FROM psina.workspace_receipts UNION ALL
      SELECT request_id FROM psina.extension_receipts) r
      LEFT JOIN psina.extension_history h USING(request_id)
      LEFT JOIN psina.extension_outbox o USING(request_id)
      WHERE h.request_id IS NULL OR o.request_id IS NULL) AS complete`);
  const counts=receipts.rows[0];
  assert.ok(counts.complete && counts.registry>0 && counts.queued===counts.personal+counts.registry);
  return {counts,digest:createHash('sha256').update(JSON.stringify(state)).digest('hex')};
}

async function workspace(lab){
  const redirectUri='https://localhost:45899/callback';
  const pair=lab.command('oidc-client','workspace',redirectUri,'https://localhost:45899/backchannel');
  const rp=await createClient({issuer:lab.base,ca:lab.ca,redirectUri,
    clientId:pair.client_id,clientSecret:pair.client_secret});
  return async person=>{
    const start=await rp.start();
    const res=await exchange(start.url,lab.ca,'GET',{Cookie:person.client.cookie});
    assert.ok([302,303].includes(res.status));
    const {accessToken,claims}=await rp.finish(start,res.headers.location);
    assert.equal(claims.sub,person.id);
    return async (changes,expected=200)=>{
      const url=lab.base+'/api/v1/workspace'+(changes?'/preferences':'?project=tide');
      const headers={Authorization:'Bearer '+accessToken,'Content-Type':'application/json'};
      const reply=await exchange(url,lab.ca,changes?'PUT':'GET',headers,JSON.stringify(changes));
      assert.equal(reply.status,expected);
      const result=JSON.parse(reply.raw);
      if(expected>=400)assert.deepEqual(result.data,{});
      return result;
    };
  };
}

async function jump(lab,portal,person){
  const start=await exchange(portal.origin+'/login',lab.ca,'GET');
  assert.ok(start.status===303 && start.headers.location.startsWith(lab.base+'/oidc/authorize?'));
  const authorization=await exchange(start.headers.location,lab.ca,'GET',{Cookie:person.client.cookie});
  assert.ok(authorization.headers.location.startsWith(portal.origin+'/callback?'));
  const done=await exchange(authorization.headers.location,lab.ca,'GET',
    {Cookie:start.headers['set-cookie'][0].split(';')[0]});
  assert.equal(done.status,303);
  const headers={Cookie:done.headers['set-cookie'][0].split(';')[0],'X-PSina':'1'};
  const api=portal.origin+'/api/v1/workspace';
  const before=await exchange(api,lab.ca,'GET',headers);
  assert.equal(before.status,200);
  const open=await exchange(api+'/open',lab.ca,'POST',{...headers,Origin:portal.origin,
    'X-CSRF':JSON.parse(before.raw).csrf,'Content-Type':'application/json'},
    JSON.stringify({project:'tide',installation:'wiki-two'}));
  assert.equal(open.status,200);
  const {url}=JSON.parse(open.raw).data;
  assert.ok(/^\/go\/[A-Za-z0-9_-]{43}$/.test(url));
  return async()=>{
    const delayed=await exchange(portal.origin+url,lab.ca,'GET',{Cookie:headers.Cookie});
    assert.ok([401,403].includes(delayed.status) && !delayed.headers.location);
    assert.equal((await exchange(api,lab.ca,'GET',headers)).status,401);
  };
}

async function unacknowledged(people,site){
  const {lead,anna,admin}=people;
  const profile=randomUUID(),project='tide';
  const {version}=await access(lead,'publish',{project,profile,expected:0,rules:[
    {product:'studio.wiki',installation_id:site.installation,object_type:'article',
      object_id:'readme',operation:'article.read',days:2}]});
  const {requests}=await access(lead,'draft',{project,profile,version,subject:anna.id,teams:[],
    expires:new Date(Date.now()+86400000).toISOString()});
  let [row]=requests;
  for(const [actor,action] of [[lead,'submit'],[lead,'lead'],[admin,'owner']]){
    row=await access(actor,action,{id:row.id,expected:row.version});
  }
  assert.equal(row.status,'applying');
  const plan=await site.wire('snapshot');
  assert.ok(plan.pending.some(p=>p.request_id===row.id && p.action==='apply'));
  return plan;
}

function acknowledge({event_id,generation,sequence,pending}){
  assert.ok(event_id && pending.length);
  return {event_id,generation,sequence,results:pending.map(({request_id,version,action})=>
    ({request_id,version,outcome:action==='apply'?'confirmed':'revoked'}))};
}

async function deniedLogin(lab,site,person,status,error){
  const attempt=await site.rp.start();
  const reply=await exchange(attempt.url,lab.ca,'GET',{Cookie:person.client.cookie});
  assert.equal(reply.status,status);
  assert.ok(!reply.headers.location);
  assert.deepEqual(JSON.parse(reply.raw),{error});
}

export function registryRestore({step,fresh,restoreIssuer}){
  return withWorkspace(async({lab,people,first,second,north,portal})=>{
    const {owner,admin,lead,anna,ilya,newstaff}=people;
    await first.transition('active',{audience:'team'});
    await first.sync();
    const context={lab,artist:anna,product:admin,owner:lead,north:newstaff};
    const a=await grantArticle(context,first);
    const b=await grantArticle(context,second);
    const unrelated=await north.login(anna);
    const matrix=()=>access(lead,'matrix',{project:'tide',subject:anna.id});
    const granted=(await matrix()).requests.find(r=>r.installation_id==='wiki-two' && r.status==='confirmed');
    assert.ok(granted);
    const login=await workspace(lab),desktop=await login(ilya);
    const before={project:'tide',order:['wiki-two','wiki-one'],hidden:[],
      expected_version:0,idempotency_key:randomUUID()};
    const after={...before,order:['wiki-two'],hidden:['wiki-two'],expected_version:1,idempotency_key:randomUUID()};
    assert.equal((await desktop(before)).data.version,1);
    const delayed=await jump(lab,portal,ilya);
    const stale=await unacknowledged(people,first);
    const initial=await witness(lab.db.admin);
    assert.equal(initial.counts.personal,1);
    let sealed,receipt,late;
    step('registry_base');
    const timings=await restoreIssuer(lab,{
      async afterBackup(){
        step('registry_revoke_after_base');
        const paused=await first.transition('paused');
        assert.ok(paused.waiting);
        await a.check(a.state,{},403);
        assert.equal((await b.check(b.state)).allowed,true);
        const row=await access(lead,'revoke',{id:granted.id,expected:granted.version});
        assert.equal(row.status,'revoking');
        late=await second.wire('snapshot');
        assert.ok(late.pending.some(r=>r.request_id===granted.id && r.action==='revoke'));
        assert.equal((await b.check(late)).allowed,false);
        // Same control-plane fixture as A15/A21. The block occurs only on
        // the source. No data repair is allowed on the replacement cluster.
        const blocked=await lab.db.migrator.query(
          "UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1 AND status='active'",[newstaff.id]);
        assert.equal(blocked.rowCount,1);
        receipt=await desktop(after);
        assert.deepEqual(receipt.data,{version:2,order:['wiki-two'],hidden:['wiki-two']});
        sealed=await witness(lab.db.admin);
        assert.notEqual(initial.digest,sealed.digest);
        assert.equal(sealed.counts.personal,2);
        assert.ok(sealed.counts.registry>initial.counts.registry);
      },
      async verify({db}){
        step('registry_credentials');
        assert.deepEqual(await witness(db.admin),sealed);
        await delayed();
        await desktop(undefined,401);
        for(const actor of [anna,owner,newstaff,admin])assert.equal((await actor.client.post('sessions')).status,403);
        await assert.rejects(second.rp.userinfo(b.token));
        await assert.rejects(north.rp.userinfo(unrelated));
        assert.equal((await lab.client().post('login',{login:newstaff.login,password:newstaff.password,
          code:newstaff.codes[0]})).status,403);
        const user=await fresh(lab,ilya),view=await login(user);
        const cold=(await view()).data;
        assert.deepEqual(cold.preferences,receipt.data);
        assert.deepEqual(cold.cards.map(c=>[c.id,c.can_open]),[['wiki-two',false]]);
        const replay=await view(after);
        assert.equal(replay.request_id,receipt.request_id);
        assert.deepEqual(replay.data,receipt.data);
        await view({...after,hidden:[]},409);
        await view(before,403);
        step('registry_ack_and_generation');
        await first.wire('ack',acknowledge(stale),403);
        await second.wire('ack',acknowledge(late),403);
        const drained=await first.sync(),renewed=await second.sync();
        assert.ok(drained.generation>stale.generation && renewed.generation>late.generation);
        assert.ok(!drained.assignments.length && !renewed.assignments.length);
        step('registry_oidc_clients');
        const person=await fresh(lab,anna);
        // Pause disables this client before the issuer can evaluate a user's
        // membership. The authorization endpoint must refuse the client itself.
        await deniedLogin(lab,first,person,400,'invalid_request');
        const {rows}=await db.admin.query(`SELECT e.installation_id,e.state,c.enabled,
          EXISTS (SELECT FROM psina.oidc_codes x WHERE x.client_id=c.client_id) AS code,
          EXISTS (SELECT FROM psina.oidc_grants g WHERE g.client_id=c.client_id
            AND g.revoked_at IS NULL) AS live
          FROM psina.extension_installations e JOIN psina.oidc_clients c USING(client_id)
          WHERE e.installation_id=$1`,[first.installation]);
        assert.deepEqual(rows,[{installation_id:first.installation,state:'paused',enabled:false,code:false,live:false}]);
        const newToken=await second.login(person);
        assert.equal((await b.check(renewed)).allowed,false);
        assert.equal((await b.check(renewed,{access_token:newToken})).allowed,false);
        assert.equal((await north.rp.userinfo(await north.login(person))).sub,anna.id);
        const leadNow=await fresh(lab,lead);
        // The same active North client must return access_denied for Tide's
        // lead, who has no North membership. Both denials forbid a redirect.
        await deniedLogin(lab,north,leadNow,403,'access_denied');
        step('registry_restored_permissions');
        assert.equal((await access(leadNow,'matrix',{project:'tide',subject:anna.id})).rights.length,0);
        const route='extensions/installations/wiki-one/status';
        await api(lab,await fresh(lab,admin))(route,{},403);
        assert.equal((await api(lab,await fresh(lab,owner))(route,{})).data.state,'paused');
        assert.deepEqual((await view()).data.cards.map(c=>[c.id,c.can_open]),[['wiki-two',true]]);
        assert.deepEqual(await witness(db.admin),sealed);
      }
    });
    return {...timings,installations:3,receipts:sealed.counts,registryMatched:true,pausedPreserved:true,
      blockedLoginDenied:true,oldAdminDenied:true,deferredJumpDenied:true,staleAcksDenied:2,
      pausedClientRejected:400,otherProjectDenied:403,layoutReplayedOnce:true,revokedRights:0,
      northPreserved:true,simulatedProductProjection:true};
  });
}
