import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {join} from 'node:path';
import {available,digest,next,root,validate} from '../../scripts/install/plan.mjs';

test('closed desired state rejects unsafe paths, ports, addresses, downgrade and extra fields',()=>{
  const desired={root,bundle:join(root,'fake'),tls:root,version:'1.0.0-rc.1',serverName:'localhost',
    host:'127.0.0.1',port:18443,dbPort:15432};
  for(const [values,reason] of [[{root:root+'-old'},'invalid_config'],[{port:15432},'invalid_ports'],
    [{dbPort:0},'invalid_ports'],[{host:'0.0.0.0'},'invalid_address'],[{serverName:'a/b'},'invalid_server_name'],
    [{integration:{}},'invalid_integration'],[{integration:{adapterPort:18443,adapterCA:'x'}},'invalid_ports'],
    [{version:'0.8.0'},'invalid_config'],[{secret:'unexpected'},'invalid_config']]){
    assert.throws(()=>validate({...desired,...values}),new RegExp(reason));
  }
});
test('resume ledger never schedules another initdb after publication of cluster',()=>{
  const up={app:'running',db:'running',automatic:true};
  assert.deepEqual(next('absent','install',{}),['claim','files','init','start-db','configure','start-app']);
  assert.deepEqual(next('cluster','install',{}),['start-db','configure','start-app']);
  assert.deepEqual(next('ready','install',up),[]);
  assert.deepEqual(next('removed','install',{}),['start-db','start-app']);
  assert.deepEqual(next('removed','remove',{}),[]);
  assert.throws(()=>next('files','restart',{}));
  assert.notEqual(digest({goal:'install',generation:0}),digest({goal:'install',generation:1}));
});
test('port check fails closed and leaves the foreign listener alive',async()=>{
  const s=createServer().listen(0,'127.0.0.1');
  await once(s,'listening');
  try{
    await assert.rejects(available('127.0.0.1',s.address().port),/port_unavailable/);
    assert.ok(s.listening);
  }finally{s.close()}
});
