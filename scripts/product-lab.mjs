// Shared PSina side of the M10–M15 integration tests.
// The product owns its local authentication, principal IDs, ACL and writes.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createTransport} from '../examples/adapter/client.mjs';
import {activate,policy} from '../adapters/lode/policy.mjs';
import {createSigner} from '../examples/adapter/proof.mjs';
import {createClient} from '../examples/oidc/client.mjs';
import {access} from './access-lab.mjs';
import {exchange,withAccounts} from './account-lab.mjs';
import {enroll} from './external-setup.mjs';
import {peer} from './mtls.mjs';

const defaults = [
  {object_type:'path',object_id:'assets',operation:'path.read'},
  {object_type:'revision',object_id:'rev2',operation:'revision.read'},
  {object_type:'revision',object_id:'rev2',operation:'shelf.propose'},
];
const same = (a,b) => b && a.object_type === b.object_type &&
  a.object_id === b.object_id && a.operation === b.operation;

async function post(who,endpoint,body) {
  const result = await who.client.post(endpoint,body);
  assert.equal(result.status,200,endpoint + ' / ' + body.action);
  return result.body;
}

// A fresh key is proved over the installation's authenticated mTLS channel.
// Never use the human's access token for a machine operation.
async function delegate(site,artist,target,params,{max_uses=1,seconds=900}) {
  const command = (action,body) => post(artist,'machine',{action,...body});
  const signer = createSigner();
  const {executor_id,version,challenge} = await command('register',{
    kind:'agent',owner:artist.id,public_key:signer.public_key,
  });
  const ref = {executor_id,version};
  const {installation,project,send} = site;
  const proof = signer.sign({action:'prove-key',installation,...ref,challenge});
  assert.equal((await send({action:'machine',proof})).ok,true);
  const scope = {...target,params,installation,project_id:project};
  const {job_id,grants:[grant]} = await command('issue',{...ref,
    targets:[{...scope,seconds,max_uses}],confirm:true,idempotency_key:randomUUID()});
  const {grant_id,generation} = grant;
  const authority = structuredClone({...scope,...ref,grant_id,generation});
  return {
    ...ref,grant,job_id,
    proof(request_id=randomUUID(),action='reserve') {
      assert.ok(action==='reserve' || action==='continue');
      return signer.sign({...authority,action,request_id});
    },
    status:() => command('status',{grant_id}),
    revoke:() => command('revoke',{grant_id,generation}),
  };
}

export function withProduct(test,{pilot=false}={}) {
  return withAccounts(async lab => {
    const {db,base:issuer,ca} = lab;
    const owner = await enroll(lab,null,'owner');
    const artists = {a:await enroll(lab,owner,'artist'),b:await enroll(lab,owner,'second')};
    const product = await enroll(lab,owner,'product');
    const project = 'tide';
    const created = await db.app.query('SELECT psina.create_project($1,$2,$3) AS ok',
      [owner.id,project,'Tide']);
    assert.equal(created.rows[0].ok,true);
    const sites = [];
    const tls = file => readFileSync(join(db.root,'tls',file+'.pem'));

    async function connect({
      name='a',peerName=name,installation='lode-sq',local_id='10',local_project='1',targets=defaults,
      redirectUri='https://127.0.0.1:8443/callback',
      logoutUri=new URL('/backchannel',redirectUri).href,prove,adapter,
      kind='lode',additional=[],inventory={},
    }={}) {
      const artist=artists[name],subject=artist.id;
      const matrix=(id=subject)=>access(owner,'matrix',{project,subject:id});
      assert.equal(typeof local_id,'string','Preserve exact local IDs');
      const {fingerprint} = peer(lab,peerName);
      targets = targets.map(({object_type,object_id,operation}) => ({object_type,object_id,operation}));
      const channel = peerName => createTransport({origin:lab.adapterBase,installation,ca,
        cert:tls(peerName+'-cert'),key:tls(peerName+'-key')});
      let transport = channel(peerName);
      function replaceTransport(name) { transport = channel(name); }
      let stopped = false;
      async function send(body) {
        if (stopped) throw new Error('Adapter stopped');
        return transport(body);
      }
      const admin = (action,body={},actor=owner) => post(actor,'adapter',{action,installation,...body});
      await admin('register',{product:kind,fingerprint,owner:product.id,
        adapter_version:'1.0',contract_version:1,capability_version:1});
      await admin('map',{project,local_project,
        targets:targets.map(t => ({...t,local_role:t.operation}))});

      const links=new Map();
      for (const person of [{name,local_id,prove},...additional]) {
        const {local_id}=person, who=artists[person.name];
        const {id,challenge} = await admin('begin-link',{},who);
        const actual = await person.prove();
        assert.ok(actual===local_id,'Authentication returned another principal');
        assert.equal((await send({action:'prove',id,challenge,local_id:actual,method:'interactive'})).ok,true);
        const report = await admin('report',{id},who);
        assert.equal(report.status,'proven');
        assert.equal(report.local_id,local_id);
        await admin('consent',{id,local_id,accept:true},who);
        const link=await activate({adapter,send,id,local_id,subject:who.id,receipt_id:randomUUID()});
        assert.ok(link.ok && link.local_id===local_id && link.link_id);
        links.set(who.id,link);
      }
      const linked=links.get(subject);

      const {client_id:clientId,client_secret:clientSecret} = lab.command('oidc-client','web',redirectUri,logoutUri);
      await admin('bind-client',{client_id:clientId});
      const rp = await createClient({issuer,clientId,clientSecret,redirectUri,ca});
      // Non-interactive browser equivalent for the test only. Follow no redirects
      // and never forward the PSina session cookie to the product or another origin.
      async function authorize(url,who=artist) {
        const input = new URL(url);
        assert.ok(input.origin===issuer && input.pathname==='/oidc/authorize' &&
          input.searchParams.get('client_id')===clientId &&
          input.searchParams.get('redirect_uri')===redirectUri && !input.username && !input.password);
        const response = await exchange(input,ca,'GET',{Cookie:who.client.cookie});
        assert.ok([302,303].includes(response.status) &&
          response.headers.location?.startsWith(redirectUri+'?'),'PSina authorization failed');
        return response.headers.location;
      }
      async function login(who=artist) {
        const attempt = await rp.start();
        const result = await rp.finish(attempt,await authorize(attempt.url,who));
        const info = await rp.userinfo(result.accessToken);
        assert.ok(result.claims.iss===issuer && result.claims.sub===who.id && info.sub===who.id);
        return {...result,subject:info.sub};
      }

      const open = () => policy({adapter,send,file:join(db.root,kind+'-'+peerName+'.sqlite'),installation,
        users:[...links.values()].map(l=>l.local_id),...inventory,verifyRecovery:async proof => proof==='lab-recovery',
        accepts:row => row.local_project===local_project && targets.some(t => same(t,row)),
        authorize:row => links.get(row.principal_id)?.local_id===row.local_id && row.project_id===project});
      let client = open();
      function stopAdapter() {
        stopped = true;
        client.close();
      }
      async function startAdapter() {
        assert.ok(stopped,'Adapter is already running');
        // Reopening the same store discards cached reads, keeps receipts and
        // requires a full snapshot before the new client can authorize work.
        client = open();
        stopped = false;
        try {
          return await sync();
        } catch (error) {
          stopAdapter();
          throw error;
        }
      }
      const status = () => admin('status');
      async function sync() {
        await client.sync();
        const state = await client.sync();
        assert.equal((await status()).waiting,false);
        return state;
      }
      async function setMode(mode) {
        await sync();
        const {inventory_id} = await client.inventory('lab-recovery');
        await admin('mode',{inventory_id,mode,pilot:mode==='pilot'?[local_id]:[],confirm:true});
        assert.equal((await sync()).mode,mode);
      }

      // One profile per target makes revoking one operation unambiguous.
      const issued = new Map();
      function known(target) {
        const found = targets.find(t => same(t,target));
        assert.ok(found,'Unmapped test target');
        return found;
      }
      async function grant(selected=targets,who=artist) {
        const requests = [];
        const subject=who.id;
        for (const t of Array.isArray(selected) ? selected : [selected]) {
          const target = known(t);
          if(who===artist) assert.ok(!issued.has(target),'Duplicate test assignment');
          const profile = randomUUID();
          const rules = [{...target,product:kind,installation_id:installation,days:2}];
          const {version} = await access(owner,'publish',{project,profile,expected:0,rules});
          const expires = new Date(Date.now()+86400000).toISOString();
          const batch = await access(owner,'draft',{project,profile,version,subject,teams:[],expires});
          assert.equal(batch.requests.length,1);
          let [row] = batch.requests;
          for (const [actor,action] of [[owner,'submit'],[owner,'lead'],[product,'owner']]) {
            row = await access(actor,action,{id:row.id,expected:row.version});
          }
          if(who===artist) issued.set(target,row.id);
          requests.push(row.id);
        }
        await sync();
        const applied = (await matrix(subject)).requests.filter(r => requests.includes(r.id));
        assert.equal(applied.length,requests.length);
        assert.ok(applied.every(r => r.status==='confirmed'));
        return applied;
      }
      async function clearExpired() {
        const {rights}=await matrix();
        assert.ok(!rights.some(r=>r.installation_id===installation || [...issued.values()].includes(r.request_id)));
        issued.clear();
      }
      async function revoke(t,{offline=false}={}) {
        const target = known(t), id = issued.get(target);
        const row = (await matrix()).requests.find(r => r.id===id);
        assert.ok(row && row.installation_id===installation && row.status==='confirmed');
        await access(owner,'revoke',{id,expected:row.version});
        if(!offline) await sync();
        issued.delete(target);
        assert.ok(!(await matrix()).rights.some(r => r.request_id===id));
      }
      async function exclude() {
        await access(owner,'exclude',{project,subject});
        // Exclusion is project-wide. A targeted revoke above only changes one site.
        for (const other of sites) {
          await other.sync();
          other.issued.clear();
        }
      }
      // Always ask the current PSina server. Product ACLs are a separate
      // prerequisite and must still be checked in Lode on every action.
      async function check(accessToken,target=targets[0]) {
        if (stopped || typeof accessToken!=='string' || !/^[A-Za-z0-9_-]{43}$/.test(accessToken)) return false;
        const current = client;
        const state = client.state();
        if (state.reconcile || state.pendingAck || !targets.some(t => same(t,target))) return false;
        const {sequence,generation} = state;
        const {object_type,object_id,operation} = target;
        const result = await send({action:'check',access_token:accessToken,principal_id:subject,
          project_id:project,local_id,object_type,object_id,operation,sequence,generation});
        return !stopped && current===client && result.allowed===true &&
          result.sequence===sequence && result.generation===generation;
      }
      const site = {kind,peerName,replaceTransport,clearExpired,issuer,ca,clientId,clientSecret,redirectUri,rp,authorize,login,send,
        get client() { return client; },stopAdapter,startAdapter,
        installation,subject,project,local_id,local_project,targets,link_id:linked.link_id,
        check,status,sync,setMode,grant,revoke,exclude,links,
        agent:(target,params={},options={}) => delegate(site,artist,known(target),params,options)};
      sites.push({sync,issued,stopAdapter});
      return site;
    }

    try {
      return await test({lab,db,owner,artists,product,project,connect});
    } finally {
      for (const site of sites) site.stopAdapter();
    }
  },{adapters:true,oidc:true,external:pilot,stablePorts:pilot||process.env.PSINA_MAINTENANCE==='1'});
}
