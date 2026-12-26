// Shared mTLS simulator fixture for A06 and A07.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {withAccounts,exchange} from './account-lab.mjs';
import {enroll} from './external-setup.mjs';
import {access} from './access-lab.mjs';
import {peer} from './mtls.mjs';
import {createClient} from '../examples/oidc/client.mjs';
import {Adapter,createTransport} from '../examples/adapter/client.mjs';

export const withAdapters = (test,{smelter=false,stablePorts=false}={}) => withAccounts(async lab => {
  const {db,command,ca,base} = lab;
  const owner = await enroll(lab,null,'owner');
  const artist = await enroll(lab,owner,'artist');
  const product = await enroll(lab,owner,'product');
  const project = 'tide', subject = artist.id, local_id = 'local-artist';
  const matrix = () => access(owner,'matrix',{project,subject});
  assert.equal((await db.app.query("SELECT psina.create_project($1,'tide','Tide') AS ok",[owner.id])).rows[0].ok,true);
  const object = {object_type:'path',object_id:'assets'};
  const read = {...object,operation:'path.read'}, write = {...object,operation:'path.write'};
  const instances = [];
  function simulator(name,kind='lode') {
    const installation = kind+'-'+name;
    const sim = {installation,kind,online:true,localPermission:true};
    const post = async body => {
      if (!sim.online) throw new Error('offline');
      if (body.action === 'ack' && sim.drop) {
        sim.drop = false;
        sim.lost = structuredClone(body);
        throw new Error('lost receipt');
      }
      return sim.send(body);
    };
    sim.open = () => new Adapter({file:join(db.root,name+'.sqlite'),installation,post,
      users:[local_id,'other'],exceptions:[],authorship:['record-1'],accepts:()=>true,
      authorize:()=>sim.localPermission,verifyRecovery:async proof=>proof==='tested'});
    sim.client = sim.open();
    sim.shared = sim.client.issue('key',null);
    sim.session = sim.client.issue('session',local_id);
    sim.other = sim.client.issue('session','other');
    sim.admin = async (action,params={},expected=200,actor=owner) => {
      const result = await actor.client.post('adapter',{action,installation,...params});
      assert.equal(result.status,expected,action);
      return result.body;
    };
    sim.status = () => sim.admin('status');
    sim.setMode = async mode => {
      const {inventory_id} = await sim.client.inventory('tested');
      const report = await sim.admin('inventory-report',{inventory_id});
      assert.deepEqual(report.authorship,['record-1']);
      if (mode==='pilot') assert.equal(report.conflicts.length,3);
      const change = {inventory_id,mode,pilot:mode==='pilot'?[local_id]:[],confirm:true};
      await sim.admin('mode',{...change,confirm:false},403);
      assert.equal((await sim.admin('mode',change)).waiting,true);
      assert.equal((await sim.client.sync()).mode,mode);
      assert.equal((await sim.status()).waiting,false);
      await sim.admin('mode',change,403);
    };
    instances.push(sim);
    return sim;
  }

  async function connect(sim,name,uri) {
    const {installation,admin,client} = sim;
    const pem = kind => readFileSync(join(db.root,'tls',name+'-'+kind+'.pem'));
    sim.send = createTransport({origin:lab.adapterBase,installation,cert:pem('cert'),key:pem('key'),ca});
    await admin('register',{product:sim.kind,fingerprint:peer(lab,name).fingerprint,
      owner:product.id,adapter_version:'1.0',contract_version:1,capability_version:1});
    await admin('map',{project,local_project:'p0',targets:sim.kind==='smelter' ?
      [{object_type:'channel',object_id:'qa',operation:'channel.package',local_role:'package-qa'}] :
      [{...read,local_role:'read'},
      {...write,local_role:name==='a'?'write':null}]});
    const {id,challenge} = await admin('begin-link',{},200,artist);
    await sim.send({action:'prove',id,challenge,local_id,method:'interactive'});
    await admin('consent',{id,local_id,accept:true},200,artist);
    await sim.send({action:'activate',id,local_id,receipt_id:randomUUID()});
    const reg = command('oidc-client','web',uri+'/callback',uri+'/backchannel');
    await admin('bind-client',{client_id:reg.client_id});
    const rp = await createClient({issuer:base,clientId:reg.client_id,clientSecret:reg.client_secret,ca,redirectUri:uri+'/callback'});
    const start = await rp.start();
    const res = await exchange(start.url,ca,'GET',{Cookie:artist.client.cookie});
    const {accessToken} = await rp.finish(start,res.headers.location);
    sim.input = {access_token:accessToken,principal_id:subject,local_id,project_id:project,...read};
    await client.sync();
    await assert.rejects(client.inventory('wrong'));
    const probe = await client.inventory('tested');
    const inventory_id = randomUUID();
    await sim.send({...probe,inventory_id,recovery_verified:false});
    await admin('mode',{inventory_id,mode:'pilot',pilot:[local_id],confirm:true},403);
    assert.equal((await sim.status()).mode,'standalone');
    await sim.setMode('pilot');
    assert.equal(client.local(sim.session,local_id),false);
    assert.equal(client.local(sim.shared,null),false);
    assert.equal(client.local(sim.other,'other'),true);
    await sim.setMode('managed');
    assert.equal(client.local(sim.other,'other'),false);
    assert.equal(client.local(sim.shared,null),false);
  }

  async function request(profile,target,servers) {
    const rules = servers.map(s=>({product:'lode',installation_id:s.installation,...target,days:2}));
    const {version} = await access(owner,'publish',{project,profile,expected:0,rules});
    const expires = new Date(Date.now()+86400000).toISOString();
    const batch = await access(owner,'draft',{project,profile,version,subject,teams:[],expires});
    assert.equal(batch.requests.length,servers.length);
    for (let r of batch.requests) {
      for (const [actor,action] of [[owner,'submit'],[owner,'lead'],[product,'owner']]) {
        r = await access(actor,action,{id:r.id,expected:r.version});
        if (r.status==='unsupported') break;
      }
    }
    return batch.requests;
  }

  try {
    const a = simulator('a'), b = simulator('b'), c = simulator('c',smelter?'smelter':'lode');
    const control = c.client.state();
    await connect(a,'a','https://127.0.0.2:8443');
    await connect(b,'b','https://127.0.0.3:8443');
    if (smelter) await connect(c,'c','https://127.0.0.1:8443');
    return await test({lab,db,owner,artist,product,subject,project,local_id,read,write,matrix,request,a,b,c,control});
  } finally {
    for (const sim of instances) sim.client.close();
  }
},{adapters:true,oidc:true,stablePorts});
