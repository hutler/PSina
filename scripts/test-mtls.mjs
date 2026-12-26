import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync} from 'node:fs';
import {request} from 'node:https';
import {join} from 'node:path';
import {withAccounts,exchange} from './account-lab.mjs';
import {enroll} from './external-setup.mjs';
import {peer} from './mtls.mjs';

const hello = {schema_version:1,action:'hello'};
const denied = {status:403,body:{error:'denied'}};

await withAccounts(async lab => {
  const config = JSON.parse(readFileSync(join(lab.db.root,'server.json'),'utf8'));
  const invalid = join(lab.db.root,'invalid-adapter.json');
  for (const [overrides,error] of [
    [{adapter_listen:undefined},'adapter_config_incomplete'],
    [{adapter_ca_file:undefined},'adapter_config_incomplete'],
    [{adapter_ca_file:'relative.pem'},'absolute_path_required'],
    [{adapter_ca_file:config.private_key_file},'adapter_ca_invalid']
  ]) {
    writeFileSync(invalid,JSON.stringify({...config,...overrides}),{mode:0o600});
    const result = spawnSync(lab.service,['serve',invalid,'--supervised'],{
      encoding:'utf8',timeout:10000,windowsHide:true
    });
    assert.equal(result.status,1);
    assert.equal(result.stdout,'');
    assert.equal(result.stderr.trim(),'psina: ' + error);
  }
  const file = name => readFileSync(join(lab.db.root,'tls',name + '.pem'));
  const client = name => ({cert:file(name+'-cert'),key:file(name+'-key')});
  const [a,b,c] = ['a','b','c'].map(name => peer(lab,name));
  assert.equal(new Set([a.fingerprint,b.fingerprint,c.fingerprint]).size,3);
  assert.notEqual(lab.adapterBase,lab.base);
  const publicReply = await exchange(lab.base+'/adapter/lode-a',lab.ca,'POST',
    {'Content-Type':'application/json'}, JSON.stringify(hello));
  assert.equal(publicReply.status,404);

  // The client must see a real TLS refusal, not an ordinary HTTP error.
  function probe({tls={},path='/adapter/lode-a',type='application/json',headers={},
    method='POST',data=JSON.stringify(hello)}={}) {
    return new Promise((resolve,reject) => {
      let tickets = 0;
      const req = request(lab.adapterBase + path,{
        agent:false,ca:lab.ca,rejectUnauthorized:true,method,...tls,
        headers:{'Content-Type':type,...headers},signal:AbortSignal.timeout(15000)
      }, async res => {
        try {
          const socket = res.socket;
          assert.equal(socket.getProtocol(),'TLSv1.3');
          assert.equal(socket.isSessionReused(),false);
          assert.equal(res.headers['cache-control'],'no-store');
          let raw = '';
          res.setEncoding('utf8');
          for await (const chunk of res) raw += chunk;
          assert.equal(tickets,0);
          resolve({status:res.statusCode,body:JSON.parse(raw)});
        } catch (e) { reject(e); }
      });
      req.once('socket',socket => socket.on('session',() => tickets++));
      req.once('error',reject);
      req.end(data);
    });
  }
  const refused = err => err.code === 'ECONNRESET' || /^ERR_(SSL|TLS)_/.test(err.code) ||
    (err.code === 'EPROTO' && /SSL alert/i.test(err.message));
  await assert.rejects(probe(), refused);
  await assert.rejects(probe({tls:{cert:file('cert'),key:file('key')}}), refused);
  await assert.rejects(probe({tls:{...client('a'),maxVersion:'TLSv1.2'}}), refused);
  assert.deepEqual(await a.post('lode-a',hello),denied);

  const owner = await enroll(lab,null,'owner');
  const product = await enroll(lab,owner,'product');
  const admin = body => owner.client.post('adapter',body);
  const register = (installation,p) => admin({
    action:'register',installation,product:'lode',fingerprint:p.fingerprint,owner:product.id,
    contract_version:1,capability_version:1,adapter_version:'1.0'
  });
  const ok = {status:200,body:{ok:true}};
  assert.deepEqual(await register('lode-a',a),ok);
  assert.deepEqual(await register('lode-b',b),ok);
  for (const [id,p] of [['lode-a',a],['lode-b',b]]) {
    const reply = await p.post(id,hello);
    assert.equal(reply.status,200);
    assert.equal(reply.body.installation,id);
    assert.equal(reply.body.schema_version,1);
  }
  assert.equal((await probe({tls:client('a')})).status,200);
  assert.deepEqual(await a.post('lode-b',hello),denied);
  assert.deepEqual(await b.post('lode-a',hello),denied);
  assert.deepEqual(await c.post('lode-a',hello),denied);
  assert.deepEqual(await a.post('lode-a',{...hello,schema_version:2}),denied);
  assert.deepEqual(await a.post('lode-a',{...hello,installation:'lode-b'}),denied);
  assert.deepEqual(await probe({tls:client('b'),headers:{
    'X-Client-Cert':a.fingerprint,'X-Forwarded-Client-Cert':a.fingerprint
  }}),denied);
  for (const invalid of [
    {path:'/auth/login'}, {path:'/adapter/lode-a?installation=lode-b'},
    {type:'text/plain'}, {method:'PUT'}, {data:'{'}, {data:'[]'},
    {data:' '.repeat(256*1024)+JSON.stringify(hello)}
  ]) assert.deepEqual(await probe({tls:client('a'),...invalid}),denied);

  assert.deepEqual(await admin({action:'revoke-cert',installation:'lode-a'}),ok);
  assert.deepEqual(await a.post('lode-a',hello),denied);
  assert.equal((await b.post('lode-b',hello)).status,200);
  await lab.restart();
  assert.deepEqual(await a.post('lode-a',hello),denied);
  assert.equal((await b.post('lode-b',hello)).status,200);
  assert.ok(!lab.logs().includes(a.fingerprint));
  console.log('T061: mTLS only, no tickets, exact leaf, version, isolation, request limits, revocation after restart passed');
},{adapters:true});
