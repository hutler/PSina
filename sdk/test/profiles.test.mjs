import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {validateManifest,signManifest,verifyManifest,createProbe,createCards,
  createOutbox,createJournal,validateBinding,validateEvent} from '../src/index.mjs';

const manifest={schema_major:1,service_type:'studio.wiki',revision:1,capabilities:{
  login:'oidc',permissions:['article.read'],activity:['article.updated'],widgets:['recent-items']
}};
const json=value=>Buffer.from(JSON.stringify(value));
test('validate and pin the original bytes, reject unknown or duplicate fields even after decoding escapes',()=>{
  const {privateKey}=generateKeyPairSync('ed25519');
  const publisherId='acme';
  const envelope=signManifest(json(manifest),{privateKey,publisherId});
  const pin={publisherId,publicKey:envelope.public_key};
  const verified=verifyManifest(envelope,pin);
  assert.deepEqual(verified,manifest);
  assert.ok(Object.isFrozen(verified.capabilities.permissions));
  assert.throws(()=>verifyManifest(envelope,{...pin,publisherId:'acme2'}));
  assert.throws(()=>verifyManifest(envelope,{...pin,publicKey:'0'.repeat(64)}));
  const changed=Buffer.concat([json(manifest),Buffer.from(' ')]).toString('base64url');
  assert.throws(()=>verifyManifest({...envelope,manifest:changed},pin));
  const login={...manifest,capabilities:{login:'oidc'}};
  assert.deepEqual(validateManifest(json(login)),login);
  const valid=json(login).toString();
  for(const bytes of [
    json({...manifest,service_type:'Wiki'}),json({...manifest,schema_major:2}),
    json({...manifest,capabilities:{login:'oidc',permissions:['article.edit']}}),
    json({...manifest,capabilities:{login:'oidc',permissions:['article.read','article.read']}}),
    json({...manifest,capabilities:{login:'oidc',widgets:['recent-items']}}),
    json({...manifest,capabilities:{login:'oidc',url:'https://invalid.test'}}),
    Buffer.from(valid.replace('"revision":1','"revision":1e0')),
    Buffer.from(valid.replace('"revision":1','"revision":1.0')),
    Buffer.from(valid.replace('"login":','"\\u006cogin":"oidc","login":')),
    Buffer.from('{"schema_major":1,'+valid.slice(1)),
    Buffer.concat([Buffer.from([239,187,191]),json(login)]),Buffer.alloc(65537)
  ])assert.throws(()=>validateManifest(bytes),/^Error: invalid_extension_manifest$/);
  assert.throws(()=>createProbe({manifest:verified,cert:'not-a-certificate'}),/invalid_probe_configuration/);
});

test('a fresh decision on every open, no markup or cross-person results',async()=>{
  const item={id:'article-1',title:'Задачи смены'},calls=[];
  let live=true;
  const cards=createCards({template:'recent-items',async check(person,card,action){
    calls.push(action);
    if(!live)throw Error('offline');
    return person==='anna' && card.id===item.id;
  }});
  assert.deepEqual(await cards.list('anna',[item]),[item]);
  assert.equal(await cards.open('other',item),null);
  assert.deepEqual(await cards.open('anna',item),item);
  for(const extra of [{url:'javascript:void(0)'},{title:'<b>bad</b>'},{title:'a\u202eb'},{id:'../read'}])
    assert.equal(await cards.open('anna',{...item,...extra}),null);
  live=false;
  assert.equal(await cards.open('anna',item),null);
  assert.deepEqual(calls,['read','open','open','open']);
  assert.throws(()=>createCards({template:'html',check:()=>true}));
});

test('M20 outbox and journal: rollback, deduplication, reconciliation, independent installation and deletion',t=>{
  const source=new DatabaseSync(':memory:'),dest=new DatabaseSync(':memory:');
  t.after(()=>{source.close();dest.close();});
  const outbox=createOutbox(source),journal=createJournal(dest);
  const a=validateBinding({studio:'studio',project:'tide',installation:'wiki-a',source:'wiki'});
  const b={...a,installation:'wiki-b'};
  const event=(bind,sequence,kind='article.updated')=>({
    schema_major:1,event_id:'e'+sequence,installation_id:bind.installation,project_id:bind.project,
    stream_id:'news',sequence,object_id:'readme',object_type:'article',object_version:sequence,
    kind,occurred_at:new Date().toISOString()
  });
  const first=event(a,1);
  assert.throws(()=>validateEvent(first,b));
  for(const change of [{title:'no'},{object_type:'share'},{kind:'article.created'},{project_id:'north'}])
    assert.throws(()=>validateEvent({...first,...change},a));
  source.exec('CREATE TABLE counters(n INTEGER)');
  assert.throws(()=>outbox.commit(a,[first],db=>{
    db.exec('INSERT INTO counters VALUES(1)');
    throw Error('interrupted');
  }));
  assert.equal(outbox.status(a).sequence,0);
  for(let i=0;i<2;i++)outbox.commit(a,[first],db=>{db.exec('INSERT INTO counters VALUES(1)');});
  assert.equal(source.prepare('SELECT count(*) n FROM counters').get().n,1);
  outbox.flush(a,journal);
  assert.deepEqual(journal.list(a),[first]);
  outbox.commit(b,[event(b,1)]);
  outbox.flush(b,journal);
  const [second,third]=[event(a,2),event(a,3)];
  outbox.commit(a,[second,third]);
  const gap=journal.accept(a,[third]);
  assert.ok(gap.reconcile);
  assert.deepEqual(journal.list(a),[]);
  outbox.ack(a,gap);
  outbox.flush(a,journal);
  assert.deepEqual(journal.list(a),[third]);
  outbox.commit(a,[event(a,4,'article.deleted')]);
  outbox.flush(a,journal);
  assert.deepEqual(journal.list(a),[]);
  assert.equal(journal.list(b).length,1);
});
