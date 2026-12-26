// A12 disposable pilot only. Never log cookies, state, codes, upstream subjects or RP tokens.
import assert from 'node:assert/strict';
import {setTimeout as delay} from 'node:timers/promises';
import {access} from './access-lab.mjs';
import {exchange} from './account-lab.mjs';
import {begin,provision} from './external-setup.mjs';
import {startProviders} from './external-lab.mjs';

async function post(client,action,input={},headers) {
  const result=await client.post(action,input,headers);
  assert.equal(result.status,200,action);
  return result.body;
}

// Use a different upstream subject at each provider. Consent to both links
// from the previously proved account; a matching email never links a user.
async function external(lab,artist,provider,purpose) {
  const {id,issuer}=provider.config;
  const subject='artist-'+id;
  provider.setUser({sub:subject});
  const c=purpose==='link'?artist.client:lab.client('Pilot');
  const {state,flow,callback}=await begin(lab,c,provider,purpose);
  const response=await exchange(callback,lab.ca,'GET',{Cookie:flow});
  assert.ok(response.status===303 && response.headers.location==='/account?external='+state);
  const headers={Cookie:[flow,c.cookie].filter(Boolean).join('; ')};
  const review=await post(c,'external-review',{state},headers);
  assert.ok(review.purpose===purpose && review.provider===id && review.issuer===issuer &&
    review.subject===subject && review.login===artist.login,'Identity mismatch');
  const result=await post(c,'external-finish',{state,confirm:true},headers);
  if(purpose==='link') assert.equal(result.ok,true);
  else assert.ok(c.cookie && c.csrf);
  return c;
}

export async function identity({lab,owner,artists,product,lode,potask,verify,grant}) {
  const artist=artists.a,subject=artist.id,project=lode.project,sites=[lode,potask];
  assert.ok(project==='tide' && potask.project===project && lode.clientId!==potask.clientId);
  const sql=(q,args)=>lab.db.migrator.query(q,args);
  const matrix=()=>access(owner,'matrix',{project,subject});
  const sync=async()=>{ for(const site of sites) await site.sync(); };
  const expected=sites.map(site=>[site.installation,site.local_id,site.link_id]);
  const checkLinks=async()=>{
    const result=await sql(
      "SELECT installation_id,local_id,id FROM psina.links WHERE principal_id=$1 AND status='active' "+
      "AND installation_id=ANY($2::text[])",[subject,sites.map(s=>s.installation)]);
    assert.equal(result.rowCount,2);
    for(const [installation,local,id] of expected) assert.ok(result.rows.some(r=>
      r.id===id && r.installation_id===installation && r.local_id===local),'Product binding changed');
  };
  const checkGrants=async()=>{
    const {rights}=await matrix();
    assert.deepEqual(rights.map(r=>r.operation).sort(),
      ['path.read','revision.read','task.propose','team.tasks']);
    for(const right of rights) {
      assert.ok(right.principal_id===subject && right.project_id===project &&
        right.lead_id===owner.id && right.owner_id===product.id && right.status==='confirmed');
    }
    return rights;
  };
  const first=await checkGrants();

  async function checkTokens(tokens,allowed) {
    for(const {site,accessToken} of tokens) {
      const targets=first.filter(r=>r.installation_id===site.installation);
      assert.equal(targets.length,2);
      for(const target of targets) assert.equal(await site.check(accessToken,target),allowed,target.operation);
    }
  }

  async function pair(method) {
    const {login,devices}=await post(artist.client,'sessions');
    const active=devices.filter(d=>d.current);
    assert.ok(login===artist.login && active.length===1 && active[0].method===method);
    const {cookie,csrf}=artist.client;
    const tokens=[];
    for(const site of sites) {
      const {claims,accessToken}=await site.login(artist);
      assert.ok(claims.sub===subject && claims.azp===site.clientId && !('upstream' in claims));
      assert.ok(method==='local'?claims.amr.includes('pwd'):claims.amr.join(',')==='federated,mfa');
      tokens.push({site,accessToken,sid:claims.sid});
    }
    // Two independently signed RP grants must point to the same PSina session.
    const proof=await sql(
      'SELECT client_id FROM psina.oidc_grants WHERE sid=ANY($1::uuid[]) AND session_id=$2 '+
      'AND principal_id=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp()',
      [tokens.map(t=>t.sid),active[0].id,subject]);
    assert.deepEqual(proof.rows.map(r=>r.client_id).sort(),sites.map(s=>s.clientId).sort());
    await checkLinks();
    await checkTokens(tokens,true);
    await verify(artist,true);
    return {tokens,cookie,csrf};
  }

  async function stale({cookie,csrf,tokens}) {
    // Replay the original cookie even if the browser cleared it on logout.
    const replay=Object.assign(lab.client('Pilot'),{cookie,csrf});
    assert.equal((await replay.post('sessions')).status,403);
    for(const {site,accessToken} of tokens) await assert.rejects(site.rp.userinfo(accessToken));
    await checkTokens(tokens,false);
  }

  const apply=async(...args)=>{
    await post(owner.client,'external-approve',{args});
    assert.equal(lab.command('external',...args).applied,true);
  };
  const {alpha,beta,close}=await startProviders({issuer:lab.base,root:lab.db.root});
  try {
    const local=await pair('local');
    for(const provider of [alpha,beta]) await provision(lab,owner,provider);
    await apply('policy','*','mfa','local,alpha,beta');
    for(const provider of [alpha,beta]) await external(lab,artist,provider,'link');
    await post(artist.client,'logout');
    await sync();
    await stale(local);

    artist.client=await external(lab,artist,alpha,'login');
    const previous=await pair('alpha');
    await apply('policy','*','mfa','local,beta');
    await apply('disable','alpha');
    await sync();
    await stale(previous);

    artist.client=await external(lab,artist,beta,'login');
    const current=await pair('beta');
    assert.deepEqual((await checkGrants()).map(r=>r.id),first.map(r=>r.id));
    console.log(JSON.stringify({T122:'sso',methods:['local','alpha','beta'],sessionsPerPair:1,
      clients:2,principal:subject,bindings:expected,previousProviderDenied:true}));

    // Wait for the actual shared deadline. No grants, sessions, or system clocks
    // are aged in SQL. Both identity tokens must still be valid at this point.
    const expiry=Math.max(...first.map(r=>Date.parse(r.ends_at)));
    const remaining=expiry-Date.now();
    assert.ok(remaining>0 && remaining<=70000,'Initial pilot grant must end within 70 seconds');
    await delay(remaining+40);
    await sync();
    const expired=await matrix();
    assert.equal(expired.rights.length,0);
    for(const r of first) assert.equal(expired.requests.find(x=>x.id===r.request_id)?.status,'expired');
    for(const {site,accessToken} of current.tokens) {
      assert.equal((await site.rp.userinfo(accessToken)).sub,subject);
    }
    await checkTokens(current.tokens,false);
    await verify(artist,false);

    async function renew(prior) {
      assert.equal((await matrix()).rights.length,0);
      await grant();
      const next=await checkGrants();
      for(const field of ['request_id','id','membership_id']) {
        const obsolete=new Set(prior.map(r=>r[field]));
        assert.ok(next.every(r=>r[field] && !obsolete.has(r[field])),'Old assignment reused: '+field);
      }
      return next;
    }
    const second=await renew(first);
    await checkTokens(current.tokens,true);
    await verify(artist,true);

    // The test installation has no HR endpoint. Only this fixture writes
    // the employment status. Production triggers close memberships, grants
    // and OIDC sessions. No test code manually clears or revokes them.
    async function employment(from,to) {
      const changed=await sql(
        "UPDATE psina.principals SET status=$3,version=version+1 "+
        "WHERE id=$1 AND status=$2 AND kind='human' RETURNING epoch",[subject,from,to]);
      assert.equal(changed.rowCount,1);
      const live=await sql(
        "SELECT 1 FROM psina.memberships WHERE principal_id=$1 AND project_id IS NOT NULL AND status='active' "+
        "UNION ALL SELECT 1 FROM psina.access_requests r JOIN psina.access_grants g ON g.request_id=r.id "+
        "WHERE r.principal_id=$1 AND psina.grant_live(g.id) "+
        "UNION ALL SELECT 1 FROM psina.oidc_grants WHERE principal_id=$1 AND revoked_at IS NULL",[subject]);
      assert.equal(live.rowCount,0);
      await sync();
      await stale(current);
      assert.equal((await matrix()).rights.length,0);
      return BigInt(changed.rows[0].epoch);
    }
    const left=await employment('active','disabled');
    const login={login:artist.login,password:artist.password,code:artist.codes.shift()};
    assert.equal((await lab.client('Pilot').post('login',login)).status,403);
    const back=await employment('disabled','active');
    assert.ok(back>left);
    await apply('policy','*','mfa','local');
    await apply('disable','beta');
    await sync();

    // Rehire starts with a new login but no project authority. Keep the
    // original artist object because the sites' later calls close over it.
    const client=lab.client('Pilot');
    await post(client,'login',login);
    artist.client=client;
    await checkLinks();
    await verify(artist,false);
    const third=await renew([...first,...second]);
    await pair('local');
    await stale(previous);
    await stale(current);
    const requests=rows=>[...new Set(rows.map(r=>r.request_id))];
    const report={methods:['local','alpha','beta'],sessionsPerPair:1,previousProviderDenied:true,
      bindings:expected,expiry:new Date(expiry).toISOString(),
      realDeadline:true,expiredRights:0,hrFixture:'principal-status',rightsAfterExit:0,
      rightsBeforeReassignment:0,staleSessionsDenied:true,initial:requests(first),
      renewed:requests(second),rehired:requests(third),activeRights:third.length};
    console.log(JSON.stringify({T122:'employment',...report}));
    return report;
  } finally {
    await close();
  }
}
