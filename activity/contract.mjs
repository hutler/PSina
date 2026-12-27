// The authenticated channel supplies the binding. Fields are never routing instructions.
export const types=Object.freeze({files:'share',potask:'task',lode:'revision',smelter:'build',shnir:'summary'});
// Binding a wiki is an explicit opt-in. The original five-source profile stays fixed.
export const supportedTypes=Object.freeze({...types,wiki:'article'});
export const verbs=Object.freeze(['created','updated','deleted','revoked']);
export const removed=e=>/\.(deleted|revoked)$/.test(e.kind);
export function requireValid(ok){if(!ok)throw Error('invalid_activity');}
export function identifier(v){
  return typeof v==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/.test(v);
}
export function validateBinding(b){
  requireValid(b && [b.studio,b.installation,b.project,b.source].every(identifier) && Object.hasOwn(supportedTypes,b.source));
  return Object.freeze({studio:b.studio,installation:b.installation,project:b.project,source:b.source});
}
export function validateEvent(e,b){
  const binding=validateBinding(b);
  requireValid(e && Object.getPrototypeOf(e)===Object.prototype && Object.keys(e).length===11);
  const {schema_major,event_id,installation_id,project_id,stream_id,sequence,object_type,object_id,
    object_version,kind,occurred_at}=e;
  requireValid(schema_major===1 && [event_id,stream_id,object_id].every(identifier) &&
    installation_id===binding.installation && project_id===binding.project &&
    Number.isSafeInteger(sequence) && sequence>0 && Number.isSafeInteger(object_version) && object_version>0 &&
    object_type===supportedTypes[binding.source] && (binding.source==='wiki'
      ? kind==='article.updated' || kind==='article.deleted' : verbs.some(v=>kind===object_type+'.'+v)) &&
    typeof occurred_at==='string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(occurred_at) &&
    Number.isFinite(Date.parse(occurred_at)) &&
    new Date(occurred_at).toISOString()===occurred_at.replace(/(\d\d:\d\d:\d\d)Z$/,'$1.000Z'));
  return Object.freeze({schema_major,event_id,installation_id,project_id,stream_id,sequence,object_type,
    object_id,object_version,kind,occurred_at});
}
export function decodeBatch(bytes,binding){
  requireValid(Buffer.isBuffer(bytes) && bytes.length<=100*8192+101);
  const array=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  requireValid(Array.isArray(array) && array.length>0 && array.length<=100);
  const ids=new Map();
  return array.map(raw=>{
    requireValid(Buffer.byteLength(JSON.stringify(raw))<=8192);
    const e=validateEvent(raw,binding);
    const value=JSON.stringify(e);
    if(ids.has(e.event_id) && ids.get(e.event_id)!==value)throw Error('activity_conflict');
    ids.set(e.event_id,value);
    return e;
  });
}
