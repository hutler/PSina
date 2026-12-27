import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {verify,compare,negotiate} from '../../sdk/contract/verify.mjs';
import {supportedTypes,validateEvent} from '../../activity/contract.mjs';

const files=verify({schemas:'schemas'});
const catalog=files['catalog.json'];
const read=file=>JSON.parse(readFileSync(file,'utf8'));
const manifest=files[catalog.formats.service], events=files[catalog.formats.event];
const sample=read('sdk/contract/examples.json');
const profiles=['login','managed','events','widget'];
for(const v of ['1.0.0','1.1.0']){
  const accepted=negotiate(v,v,profiles);
  assert.equal(accepted.wikiEvents,v==='1.1.0');
  assert.deepEqual(accepted.profiles,profiles);
}
for(const v of ['1.0.0','1.2.0','2.0.0',null])assert.throws(()=>negotiate('1.1.0',v,profiles));
for(const p of [['login','future'],['login','widget'],['managed'],[]])
  assert.throws(()=>negotiate('1.1.0','1.1.0',p));
compare(files,structuredClone(files));
for(const change of [
  f=>f[catalog.formats.service].required.pop(),
  f=>f[catalog.formats.event].required.shift(),
  f=>f[catalog.policies].operations[0].effect='other',
  f=>f['catalog.json'].profiles.managed.targets['article.read']='project',
  f=>f['catalog.json'].schema_major=2,
  f=>f['catalog.json'].profiles.login.pkce='plain',
  f=>delete f[catalog.http].components.securitySchemes.session
]){
  const other=structuredClone(files);change(other);
  assert.throws(()=>compare(files,other),/incompatible_contract/);
}
assert.deepEqual(catalog.profiles.events.sources,supportedTypes);
assert.deepEqual(events.properties.object_type.enum,Object.values(supportedTypes));
assert.deepEqual(events.oneOf.at(-1).properties.kind.enum,['article.updated','article.deleted']);
assert.deepEqual(Object.keys(catalog.profiles.managed.targets).sort(),
  manifest.properties.capabilities.properties.permissions.items.enum.toSorted());
assert.deepEqual(Object.keys(validateEvent(sample.article,sample.binding)),events.required);
validateEvent({...sample.article,kind:'article.deleted'},sample.binding);
for(const delta of sample.forbiddenDeltas)
  assert.throws(()=>validateEvent({...sample.article,...delta},sample.binding));
const probe=p=>Object.keys(p).length===2 && p.schema_version===catalog.profiles.managed.schema_version &&
  p.action==='probe';
assert.ok(probe(sample.probe) && !sample.forbiddenProbes.some(probe));
for(const name of ['login','wiki','files','messenger']){
  const item=read('schemas/extensions/'+name+'.json');
  assert.equal(item.schema_major,1);
  assert.deepEqual(Object.keys(item).sort(),manifest.required.toSorted());
  for(const [key,value] of Object.entries(item.capabilities)){
    const field=manifest.properties.capabilities.properties[key];
    if(field.const)assert.equal(value,field.const);
    else assert.ok(value.every(v=>field.items.enum.includes(v)));
  }
}
assert.doesNotMatch(JSON.stringify(sample),/private key|password|credential|bearer|secret|access_token/i);
console.log(JSON.stringify({test:'T221',versions:['1.0.0','1.1.0'],breakingChangesDenied:7,
  profiles,manifests:4,negativeEvents:sample.forbiddenDeltas.length}));
