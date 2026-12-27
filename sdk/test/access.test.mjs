import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {bindAccess} from '../src/access.mjs';
import {createAccess} from '../src/index.mjs';

const installation='wiki-a',project='tide';
const target={project_id:project,principal_id:'anna',local_id:'42',object_type:'article',
  object_id:'readme',operation:'article.read'};
const question={...target,access_token:randomBytes(32).toString('base64url')};
const row={...target,request_id:'request',version:4,local_role:'reader',local_project:'p0',
  expires_at:new Date(Date.now()+3600000).toISOString()};
const assignment={request_id:row.request_id,version:row.version,action:'apply',removal:false};
const grant={sequence:3,generation:4,read:false,ttl_ms:0,allowed:true};
const snapshot=(changes={})=>({schema_version:1,installation,sequence:3,generation:4,snapshot:true,
  mode:'managed',inventory_id:null,pilot:[],assignments:[row],pending:[],event_id:null,...changes});
function options(t){
  const dir=mkdtempSync(join(tmpdir(),'psina-access-'));
  t.after(()=>rmSync(dir,{force:true,recursive:true}));
  return {file:join(dir,'rights.sqlite'),installation,project,
    accepts:r=>r.local_role==='reader' && r.local_project==='p0' && r.object_id==='readme',
    authorize:r=>r.local_id==='42'};
}

test('one committed receipt survives a lost ACK, access fails closed until snapshot, restart and revoke',async t=>{
  const opts=options(t);
  const first=snapshot({pending:[assignment],event_id:randomUUID()});
  const revoked=snapshot({sequence:4,generation:5,event_id:randomUUID(),assignments:[],
    pending:[{request_id:'request',action:'revoke',version:6}]});
  const acks=[];
  let next=first;
  const post=async body=>{
    if(body.action==='snapshot')return next;
    if(body.action==='check')return grant;
    if(body.action==='ack'){
      acks.push(body);
      if(acks.length===1)throw Error('lost');
      next={...next,pending:[],event_id:null};
      return {ok:true};
    }
    throw Error('unexpected');
  };
  let a=bindAccess(opts,post);
  try{
    await assert.rejects(a.sync(),/access_unavailable/);
    assert.ok(a.state().pendingAck);
    assert.equal(await a.check(question),false);
    a.close();
    assert.throws(()=>bindAccess({...opts,installation:'wiki-b'},post));
    assert.throws(()=>bindAccess({...opts,project:'north'},post));
    a=bindAccess(opts,post);
    assert.equal(await a.check(question),false);
    await Promise.all([a.sync(),a.sync()]);
    assert.equal(acks.length,2);
    assert.deepEqual(acks[0],acks[1]);
    assert.equal(acks[0].results[0].outcome,'confirmed');
    assert.equal(await a.check(question),true);
    next=revoked;
    await a.sync();
    assert.equal(acks[2].results[0].outcome,'revoked');
    assert.equal(await a.check(question),false);
  }finally{a.close();}
});

test('exact scope and generation, no positive cache or downgrade, local ACL rechecked after RPC',async t=>{
  const opts=options(t);
  let current=snapshot(),reply=grant,live=true,checked=0;
  const a=bindAccess({...opts,authorize:()=>live},async body=>{
    if(body.action==='snapshot')return current;
    checked++;
    if(!reply)throw Error('offline');
    if(reply==='interrupted'){live=false;return grant;}
    return reply;
  });
  try{
    await a.sync();
    for(const delta of [{local_id:'43'},{principal_id:'other'},{access_token:'jwt'},
      {project_id:'north'},{object_id:'other'},{operation:'article.edit'},{installation:'wiki-b'}])
      assert.equal(await a.check({...question,...delta}),false);
    assert.equal(checked,0);
    assert.equal(await a.check(question),true);
    for(const value of [null,{...grant,allowed:false},{...grant,ttl_ms:60000},'interrupted']){
      reply=value;
      assert.equal(await a.check(question),false);
    }
    live=true;
    reply={...grant,generation:5,sequence:4};
    assert.equal(await a.check(question),false);
    assert.ok(a.state().reconcile);
    await assert.rejects(a.sync(),/access_denied/);
    current=snapshot({generation:5,sequence:4});
    await a.sync();
    assert.equal(await a.check(question),true);
    for(const change of [{mode:'standalone'},{installation:'wiki-b'},
      {assignments:[{...row,project_id:'north'}]},{assignments:[{...row,local_project:'p1'}]}]){
      current=snapshot({generation:5,sequence:4,...change});
      await assert.rejects(a.sync(),/access_denied/);
      assert.equal(await a.check(question),false);
    }
  }finally{a.close();}
});

test('credential and interactive proof required, unsupported assignment never creates rights',async t=>{
  const opts=options(t);
  assert.throws(()=>createAccess({...opts,origin:'https://test.invalid'}),/access_configuration/);
  assert.throws(()=>bindAccess({...opts,authorize:undefined},async()=>grant));
  const proof={id:randomUUID(),local_id:'42'},receipt_id=randomUUID(),link_id=randomUUID();
  const frames=[snapshot({pending:[assignment],event_id:randomUUID(),assignments:[{...row,local_role:'unknown'}]}),
    snapshot({assignments:[]})];
  let ack,method;
  const a=bindAccess(opts,async body=>{
    switch(body.action){
      case 'probe':return {ok:true};
      case 'prove':method=body.method;return {ok:true,id:proof.id};
      case 'activate':return {ok:true,...proof,receipt_id,link_id};
      case 'snapshot':return frames.shift();
      case 'ack':ack=body;return {ok:true};
      default:throw Error();
    }
  });
  try{
    await a.probe();
    await a.prove({...proof,challenge:randomBytes(32).toString('hex')});
    assert.equal(method,'interactive');
    assert.equal((await a.activate({...proof,receipt_id})).link_id,link_id);
    await assert.rejects(a.activate({...proof,receipt_id:randomUUID()}));
    await a.sync();
    assert.equal(ack.results[0].outcome,'unsupported');
    assert.equal(a.state().assignments.length,0);
  }finally{a.close();}
});
