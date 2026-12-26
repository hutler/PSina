import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { withAccounts } from './account-lab.mjs';
import { enroll } from './external-setup.mjs';
import { peer } from './mtls.mjs';

await withAccounts(async lab => {
  const {db} = lab;
  const owner = await enroll(lab,null,'owner');
  const artist = await enroll(lab,owner,'artist');
  const product = await enroll(lab,owner,'product');
  const a = peer(lab,'a'), b = peer(lab,'b'), c = peer(lab,'c');
  const first = 'lode-a', second = 'lode-b';
  const sql = (text,args) => db.migrator.query(text,args);
  const links = async () => (await sql(`SELECT installation_id,principal_id,local_id FROM psina.links
    WHERE status='active' ORDER BY installation_id,local_id`)).rows;
  const check = async (promise,expected,action) => {
    const response = await promise;
    assert.equal(response.status,expected,action);
    return response.body;
  };
  const user = (actor,action,params,status=200) =>
    check(actor.client.post('adapter',{action,...params}),status,action);
  const rpc = (remote,installation,action,fields={},status=200) =>
    check(remote.post(installation,{action,schema_version:1,...fields}),status,action);
  const register = (installation,remote) => ({installation,product:'lode',fingerprint:remote.fingerprint,
    owner:product.id,adapter_version:'1.0',contract_version:1,capability_version:1});

  for (const command of ["SELECT psina.adapter_admin('owner','{}')",
    "SELECT psina.adapter_identity('lode-a','{}')",'SELECT * FROM psina.adapter_links',
    'SELECT * FROM psina.adapter_registry']) {
    await assert.rejects(db.app.query(command),{code:'42501'});
  }
  for (const id of ['tide','copy']) {
    assert.equal((await db.app.query("SELECT psina.create_project($1,$2,'Tide') AS ok",
      [owner.id,id])).rows[0].ok,true);
  }
  await user(artist,'register',register(first,a),403);
  await user(owner,'register',{...register(first,a),contract_version:2},403);
  await user(owner,'register',{...register(first,a),capability_version:0},403);
  await user(owner,'register',{...register(first,a),owner:'missing'},403);
  await user(owner,'register',{...register(first,a),fingerprint:'invalid'},403);
  for (const [inst,remote] of [[first,a],[second,b]]) {
    assert.deepEqual(await user(owner,'register',register(inst,remote)),{ok:true});
    assert.deepEqual(await rpc(remote,inst,'hello'),
      {installation:inst,schema_version:1,capability_version:1});
  }
  await user(owner,'register',register('additional',a),403);
  assert.equal((await sql("SELECT * FROM psina.installations WHERE id='additional'")).rowCount,0);
  assert.equal((await sql('SELECT * FROM psina.product_owners WHERE principal_id=$1',[product.id])).rowCount,2);
  await rpc(a,second,'hello',{},403);
  await rpc(c,first,'hello',{},403);
  await rpc(a,first,'hello',{schema_version:2},403);
  await rpc(a,first,'hello',{installation:second},403);
  const read = {object_type:'path',object_id:'assets',operation:'path.read',local_role:'read'};
  const write = {...read,operation:'path.write',local_role:null};
  const mapping = {installation:first,project:'tide',local_project:'p0',targets:[read,write]};
  await user(product,'map',mapping,403);
  await user(owner,'map',{...mapping,project:'Tide'},403);
  await user(owner,'map',{...mapping,targets:[read,{...write,operation:'summary.read'}]},403);
  await user(owner,'map',{...mapping,targets:[{...read,object_id:'assets/raw'}]},403);
  await user(owner,'map',{...mapping,targets:[read,read]},403);
  assert.equal((await sql('SELECT * FROM psina.project_maps')).rowCount,0);
  for (const installation of [first,second]) {
    assert.deepEqual(await user(owner,'map',{...mapping,installation}),{ok:true});
  }
  await user(owner,'map',{...mapping,local_project:'p1'},403);
  await user(owner,'map',{...mapping,project:'copy'},403);
  assert.deepEqual((await sql(`SELECT DISTINCT project_id,operation,local_role FROM psina.access_targets
    ORDER BY operation`)).rows,[{project_id:'tide',operation:'path.read',local_role:'read'},
    {project_id:'tide',operation:'path.write',local_role:null}]);

  const begin = (actor,installation) => user(actor,'begin-link',{installation});
  const proof = ({id,challenge},local_id) => ({id,challenge,local_id,method:'interactive'});
  const consent = (installation,id,local_id) => ({installation,id,local_id,accept:true});
  const receipt = (id,local_id) => ({id,local_id,receipt_id:randomUUID()});
  const local = 'Legacy-Aa_370';
  const inspect = (remote,installation,local_ids) => rpc(remote,installation,'inspect',{local_ids});
  assert.deepEqual(await inspect(a,first,[local,'duplicate','duplicate',local.toLowerCase()]),
    {ok:true,statuses:['available','conflict','conflict','available']});
  assert.equal((await sql('SELECT * FROM psina.adapter_links')).rowCount,0);
  assert.deepEqual(await links(),[]);
  await rpc(a,first,'inspect',{local_ids:[null]},403);
  await rpc(a,first,'inspect',{local_ids:[local],principal_id:artist.id},403);
  await rpc(a,second,'inspect',{local_ids:[local]},403);
  const stale = await begin(artist,first);
  const ticket = await begin(artist,first);
  const {id} = ticket;
  const claim = proof(ticket,local);
  const info = {installation:first,id};
  const ack = receipt(id,local);
  assert.equal((await user(artist,'report',info)).status,'pending');
  await user(product,'report',info,403);
  await user(artist,'report',{...info,installation:second},403);
  await user(artist,'consent',consent(first,id,local),403);
  await rpc(a,first,'prove',proof(stale,local),403);
  await rpc(b,second,'prove',claim,403);
  await rpc(a,first,'prove',{...claim,challenge:stale.challenge},403);
  await rpc(a,first,'prove',{...claim,method:'shared_key'},403);
  await rpc(a,first,'prove',{...claim,actor:artist.id},403);
  await rpc(a,first,'prove',{...claim,schema_version:2},403);
  await rpc(a,first,'activate',ack,403);
  assert.deepEqual(await links(),[]);
  assert.deepEqual(await rpc(a,first,'prove',claim),{ok:true,id});
  assert.deepEqual(await inspect(a,first,[local]),{ok:true,statuses:['reserved']});
  await rpc(a,first,'prove',claim,403);
  const report = await user(artist,'report',info);
  assert.equal(report.status,'proven');
  assert.equal(report.local_id,local);
  assert(!('challenge' in report));
  await rpc(a,first,'activate',ack,403);
  await user(artist,'consent',{...consent(first,id,local),accept:false},403);
  await user(artist,'consent',consent(first,id,local.toLowerCase()),403);
  await user(product,'consent',consent(first,id,local),403);
  const collision = await begin(product,first);
  await rpc(a,first,'prove',proof(collision,local),403);
  assert.deepEqual(await user(artist,'consent',consent(first,id,local)),{ok:true,id});
  assert.equal((await user(artist,'report',info)).status,'consented');
  await rpc(a,first,'activate',{...ack,local_id:local.toLowerCase()},403);
  await rpc(b,second,'activate',ack,403);
  assert.deepEqual(await links(),[]);

  // The first acknowledgement may be lost in transit. Both concurrent
  // retries must resolve to one stored receipt and one immutable local ID.
  const [one,two] = await Promise.all([rpc(a,first,'activate',ack),rpc(a,first,'activate',ack)]);
  assert.deepEqual(one,two);
  assert.ok(one.link_id && one.receipt_id===ack.receipt_id && one.local_id===local);
  assert.deepEqual(await rpc(a,first,'activate',ack),one);
  assert.equal((await user(artist,'report',info)).status,'active');
  assert.deepEqual(await inspect(a,first,[local]),{ok:true,statuses:['conflict']});
  assert.deepEqual(await inspect(b,second,[local]),{ok:true,statuses:['available']});
  await rpc(a,first,'activate',receipt(id,local),403);
  await rpc(a,first,'activate',{...ack,local_id:'another'},403);
  await rpc(a,first,'prove',proof(collision,local),403);
  await user(artist,'begin-link',{installation:first},403);
  assert.deepEqual(await links(),[{installation_id:first,principal_id:artist.id,local_id:local}]);
  assert.equal((await sql("SELECT * FROM psina.auth_events WHERE action='adapter.activate'")).rowCount,1);

  // The same old product identifier belongs to another person on server B.
  const next = await begin(product,second);
  await rpc(b,second,'prove',proof(next,local));
  await user(product,'consent',consent(second,next.id,local));
  await rpc(b,second,'activate',receipt(next.id,local));
  assert.deepEqual(await links(),[{installation_id:first,principal_id:artist.id,local_id:local},
    {installation_id:second,principal_id:product.id,local_id:local}]);

  const expiry = await begin(artist,second);
  await rpc(b,second,'prove',proof(expiry,'legacy-b'));
  await user(artist,'consent',consent(second,expiry.id,'legacy-b'));
  await sql("UPDATE psina.sessions SET mfa=clock_timestamp()-interval '5 minutes' WHERE principal_id=$1",
    [artist.id]);
  await rpc(b,second,'activate',receipt(expiry.id,'legacy-b'),403);
  await user(artist,'begin-link',{installation:second},403);
  assert.equal((await links()).length,2);

  await user(product,'revoke-cert',{installation:first},403);
  assert.deepEqual(await user(owner,'revoke-cert',{installation:first}),{ok:true});
  await rpc(a,first,'hello',{},403);
  await rpc(a,first,'inspect',{local_ids:[local]},403);
  await rpc(a,first,'activate',ack,403);
  await user(owner,'register',register('recycled',a),403);
  assert.equal((await rpc(b,second,'hello')).installation,second);
  assert.equal((await sql('SELECT count(*)::int AS n FROM psina.access_grants')).rows[0].n,0);
  assert.ok(!lab.logs().includes(ticket.challenge),'challenge must not enter service logs');
  console.log(JSON.stringify({adapters:'ok',mtls:true,servers:2,proof:'interactive',
    duplicateReceipts:0,collision:'denied',expired:'denied',revokedCertificate:'denied'}));
},{adapters:true});
