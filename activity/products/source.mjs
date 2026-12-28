import { isDeepStrictEqual as same } from 'node:util';
import { identifier, removed, types, validateBinding, validateEvent } from '../contract.mjs';

export const retention=30*86400000;
export function requireState(ok){
  if(!ok)throw Error('product_activity');
}

// The capture row is the product's transactional outbox. The relay can die
// on either side of commit(): the position lives in the durable sender DB.
export function feed(identity,stream,localProject,read,latest,position){
  const binding=validateBinding(identity);
  const object_type=types[binding.source];
  requireState(identifier(stream));
  function envelope(row){
    return validateEvent({schema_major:1,installation_id:binding.installation,project_id:binding.project,
      stream_id:stream,event_id:row.eid,sequence:Number(row.seq),object_type,object_id:row.oid,
      object_version:Number(row.seq),kind:object_type+'.'+row.verb,
      occurred_at:new Date(Number(row.ms)).toISOString()},binding);
  }
  async function relay(sender){
    const state=sender.status(binding);
    requireState(!state.stream || stream===state.stream);
    const high=Number(await position());
    requireState(Number.isSafeInteger(high) && high>=state.sequence);
    const events=(await read(state.sequence)).map(envelope);
    // Missing retention history requires an explicit recovery, even when
    // every physical row is gone. Never reset an empty sender to the head.
    requireState(events.length?events[0].sequence===state.sequence+1:state.sequence===high);
    if(events.length)sender.commit(binding,events);
    return events.length;
  }
  async function current(event){
    const wanted=validateEvent(event,binding);
    if(removed(wanted) || wanted.stream_id!==stream || Date.parse(wanted.occurred_at)+retention<=Date.now())
      return null;
    const row=await latest(wanted.sequence);
    return row && same(wanted,envelope(row))?row:null;
  }
  return Object.freeze({binding,localProject,stream,relay,current});
}

// Called only by the authenticated, single-use read/open dispatcher. Neither
// an event supplied by a browser nor a previous resolve() result is authority.
export function product(feed,inspect){
  const matches=b=>same(validateBinding(b),feed.binding);
  async function view({binding,person,event,signal}){
    if(signal?.aborted || !matches(binding) || !identifier(person))return null;
    const canonical=validateEvent(event,feed.binding);
    const row=await feed.current(canonical);
    if(!row || signal?.aborted)return null;
    let response;
    try {response=await inspect(person,row,signal);}
    catch {return null;}
    if(!response || signal?.aborted || !await feed.current(canonical) || signal?.aborted)return null;
    return response;
  }
  async function resolve({binding,person,events,operation,signal}){
    requireState(Array.isArray(events) && events.length<=100 &&
      (operation==='read' || (operation==='open' && events.length===1)));
    if(!matches(binding))return [];
    const result=[];
    for(const event of events){
      if(signal?.aborted)return [];
      const canonical=validateEvent(event,feed.binding);
      if(await view({binding,person,event:canonical,signal}))result.push(canonical.event_id);
    }
    return signal?.aborted?[]:result;
  }
  function path(event){
    const e=validateEvent(event,feed.binding);
    if(feed.binding.source!=='files' || removed(e) || e.stream_id!==feed.stream)return null;
    requireState(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(e.object_id));
    return '/shares/'+e.object_id;
  }
  return Object.freeze({resolve,path,view});
}
