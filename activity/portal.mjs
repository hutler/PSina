import {createHash,createHmac,randomBytes} from 'node:crypto';
import {supportedTypes as types,validateBinding,requireValid as need,identifier} from './contract.mjs';

const random=()=>randomBytes(32).toString('base64url');
const compare=(a,b)=>a===b?0:a<b?-1:1;
const keyOf=b=>JSON.stringify([b.studio,b.project,b.installation]);
const context=c=>JSON.stringify([c.studio,c.project,c.person,c.session]);
const live=c=>need(c.live()===true);
const allowed=(c,b)=>b.studio===c.studio && b.project===c.project && c.installations.includes(b.installation);

// Local service boundary. A channel owns a private issuance table, never an
// OIDC credential. Only the registered receiver can consume the capability.
export function channel(product,now=Date.now){
  const binding=validateBinding(product.binding);
  const receipts=new WeakMap();
  const generation=ctx=>product.generation?.(ctx.person)??1;
  const sessionKey=randomBytes(32);
  function issue(ctx,operation,events){
    live(ctx);
    need(allowed(ctx,binding) && ['read','open'].includes(operation) && events.length>0 && events.length<=100);
    const capability=Object.freeze({});
    receipts.set(capability,{principal:context(ctx),operation,events:[...events],until:now()+30000,
      generation:generation(ctx),current:ctx.live});
    return capability;
  }
  async function consume(capability,ctx,operation,events,signal){
    const proof=receipts.get(capability);
    receipts.delete(capability);
    const valid=()=>proof && proof.current()===true && ctx.live()===true && !signal.aborted &&
      proof.principal===context(ctx) && proof.generation===generation(ctx) && now()<proof.until &&
      allowed(ctx,binding) && proof.operation===operation;
    need(valid() && proof.events.length===events.length && events.every((e,i)=>e===proof.events[i] &&
      e.project_id===binding.project && e.installation_id===binding.installation &&
      e.object_type===types[binding.source] && Object.isFrozen(e)));
    const session=createHmac('sha256',sessionKey).update(ctx.session).digest('hex');
    const input={binding,person:ctx.person,session,events:Object.freeze([...events]),operation,signal};
    const ids=await product.resolve(input);
    need(valid() && Array.isArray(ids) && ids.length<=events.length);
    const result=new Set(ids);
    need(result.size===ids.length);
    const visible=events.filter(e=>result.has(e.event_id));
    need(visible.length===ids.length);
    if(operation==='read')return visible;
    need(visible.length===1 && events.length===1);
    const event=visible[0],path=product.path(event);
    if(path!==null){
      need(typeof path==='string' && /^\/(shares|activity)\/[a-zA-Z0-9_-]{1,96}$/.test(path));
      return {installation:binding.installation,path};
    }
    const view=await product.view({...input,event});
    need(valid() && view && view.type===event.object_type);
    return {installation:binding.installation,view};
  }
  return {binding,issue,consume};
}
async function bounded(fn,timeout){
  const signal=AbortSignal.timeout(timeout);
  const start=performance.now();
  const result=await Promise.race([fn(signal),new Promise((_,fail)=>
    signal.addEventListener('abort',()=>fail(Error('offline')),{once:true}))]);
  need(!signal.aborted && performance.now()-start<=timeout);
  return result;
}

export function createPortal({journal,sources,now=Date.now,timeout=1000}){
  need(Number.isInteger(timeout) && timeout>0 && timeout<=1000);
  const secret=randomBytes(32);
  const channels=sources.map(p=>channel(p,now));
  need(new Set(channels.map(c=>keyOf(c.binding))).size===channels.length);
  const cursors=new Map();
  function cardId(ctx,b,e){
    return createHmac('sha256',secret).update(JSON.stringify([context(ctx),b.installation,e.stream_id,e.event_id]))
      .digest('base64url');
  }
  function select(ctx){
    live(ctx);
    need([ctx.person,ctx.session,ctx.studio,ctx.project].every(s=>typeof s==='string' && s.length>0));
    return channels.filter(c=>allowed(ctx,c.binding));
  }
  async function page(ctx,{limit=20,source,cursor}={}){
    need(Number.isInteger(limit) && limit>0 && limit<=50 && (source===undefined ||
      (identifier(source) && Object.hasOwn(types,source))));
    const scope=JSON.stringify([context(ctx),source,limit]);
    const state=cursors.get(cursor);
    if(cursor!==undefined)need(state && state.scope===scope && state.until>now());
    const results=await Promise.all(select(ctx).map(async c=>{
      const b=c.binding;
      try{
        const rows=journal.list(b);
        if(!rows.length)return [];
        const visible=await bounded(async signal=>{
          const accepted=[];
          for(let offset=0;offset<rows.length;offset+=100){
            const events=rows.slice(offset,offset+100);
            const proof=c.issue(ctx,'read',events);
            accepted.push(...await c.consume(proof,ctx,'read',events,signal));
          }
          return accepted;
        },timeout);
        return visible.map(e=>({e,b}));
      }catch{return [];}
    }));
    live(ctx);
    const counts={},items=[];
    for(const group of results)for(const item of group){
      const name=item.b.source;
      counts[name]=(counts[name]??0)+1;
      if(!source || name===source)items.push(item);
    }
    items.sort((x,y)=>Date.parse(y.e.occurred_at)-Date.parse(x.e.occurred_at) ||
      compare(x.b.installation,y.b.installation) || compare(x.e.event_id,y.e.event_id));
    const offset=state?.offset??0;
    let next=null;
    if(state || offset+limit<items.length){
      const fingerprint=createHash('sha256').update(JSON.stringify(items.map(({e,b})=>
        [b.installation,e.stream_id,e.event_id]))).digest('hex');
      if(state)need(state.fingerprint===fingerprint);
      if(offset+limit<items.length){
        for(const [key,record] of cursors){
          if(record.until>now() && cursors.size<4096)break;
          cursors.delete(key);
        }
        next=random();
        cursors.set(next,{scope,offset:offset+limit,fingerprint,until:now()+30000});
      }
    }
    return {items:items.slice(offset,offset+limit).map(({e,b})=>({
      source:b.source,id:cardId(ctx,b,e),occurred_at:e.occurred_at})),counts,total:items.length,next};
  }
  async function open(ctx,id){
    need(typeof id==='string' && /^[a-zA-Z0-9_-]{43}$/.test(id));
    for(const c of select(ctx)){
      const e=journal.list(c.binding).find(event=>cardId(ctx,c.binding,event)===id);
      if(!e)continue;
      const result=await bounded(signal=>c.consume(c.issue(ctx,'open',[e]),ctx,'open',[e],signal),timeout);
      live(ctx);
      return result;
    }
    throw Error('denied');
  }
  return {page,open,cardId};
}
