import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {types,validateEvent,decodeBatch,removed,verbs} from '../../activity/contract.mjs';
const schema=file=>JSON.parse(readFileSync(new URL('../../schemas/extensions/activity.'+file+'.json',import.meta.url)));
const examples=schema('examples'),spec=schema('schema');
assert.equal(examples.length,5);
for(const [i,source] of Object.keys(types).entries()){
  const b={studio:'studio',project:'tide',installation:source+'-a',source};
  const e=examples[i];
  assert.deepEqual(Object.keys(validateEvent(e,b)),spec.required);
  assert.deepEqual(spec.oneOf[i].properties.kind.enum,verbs.map(v=>types[source]+'.'+v));
  assert.ok(removed(validateEvent({...e,kind:types[source]+'.deleted'},b)));
  const batch=rows=>decodeBatch(Buffer.from(JSON.stringify(rows)),b);
  assert.deepEqual(batch([e,e]),[e,e]);
  for(const delta of [{installation_id:'foreign'},{project_id:'north'},{schema_major:2},{url:'https://example.org'},
    {title:'private'},{stream_id:'../x'},{object_id:'a/b'},{occurred_at:'2026-02-31T12:15:00Z'},
    {sequence:0},{object_type:'unknown'},{object_version:0},{kind:'other.created'}])
    assert.throws(()=>batch([{...e,...delta}]));
  assert.throws(()=>batch([e,{...e,object_id:'different'}]),/activity_conflict/);
  assert.throws(()=>batch(Array(101).fill(e)));
  assert.throws(()=>batch([{...e,extra:'a'.repeat(8192)}]));
}
console.log(JSON.stringify({contract:1,sources:5,negative:75}));
