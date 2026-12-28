import { scope } from '../../adapters/lode/work.mjs';
import { transfers } from '../../files/shares.mjs';
import { product, requireState } from './source.mjs';
export { installSQLite, sqliteFeed, pruneSQLite } from './sqlite.mjs';
export { installPostgres, postgresFeed, prunePostgres } from './postgres.mjs';

// Register only verified RP callback results in the trusted adapter process.
// The portal supplies neither the product login nor the local user ID.
function sessions(feed,rp,clientId,authenticate,inspect){
  const active=new Map();
  let version=0;
  const generation=person=>{
    const row=active.get(person);
    return row && row.until>Date.now()?row.version:0;
  };
  async function signIn(login){
    const {claims:{sub,azp,exp,sid},accessToken}=login;
    requireState(azp===clientId && sub && sid && Number.isSafeInteger(exp) && exp*1000>Date.now());
    requireState((await rp.userinfo(accessToken)).sub===sub);
    const session=await authenticate(login);
    for(const [id,s] of active)if(s.until<=Date.now())active.delete(id);
    active.set(sub,{...session,sid,until:exp*1000,accessToken,version:++version});
  }
  function signOut(sub,sid){
    if(active.get(sub)?.sid===sid)active.delete(sub);
  }
  const service=product(feed,async(person,row,signal)=>{
    const current=active.get(person);
    const live=()=>current && active.get(person)===current && current.until>Date.now() && !signal?.aborted;
    if(!live())return null;
    const view=await inspect(current,person,row,live);
    return live()?view:null;
  });
  return Object.freeze({...service,signIn,signOut,generation});
}

export function filesProduct({feed,store,authority,rp,clientId}){
  const {project,source}=feed.binding;
  requireState(source==='files' && project===feed.localProject);
  const shares=transfers({project,store});
  return sessions(feed,rp,clientId,async login=>{
    await authority({operation:'session',actor:login.claims.sub,accessToken:login.accessToken});
    return {};
  },async({accessToken},actor,row,live)=>{
    const check=(operation,owner,recipient)=>{
      requireState(live() && operation==='file.read' && actor===recipient);
      return authority({operation,actor,owner,recipient,accessToken});
    };
    const grant=await shares.authorize({actor,check},row.ref);
    requireState(grant.id===row.oid && grant.recipient===actor);
    return {type:'share'};
  });
}

const integer=n=>Number.isSafeInteger(n) && n>0;
const products={potask:'potaskuha',smelter:'smelter',shnir:'shnir',lode:'lode'};
export function adapterProduct({feed,site,adapter,objects=new Map()}){
  const {source,installation,project}=feed.binding;
  requireState(products[source]===site.kind && site.installation===installation &&
    site.project===project && site.local_project===feed.localProject);
  const mappings=structuredClone(objects);
  const lode=source==='lode'?scope({adapter,installation,project,send:site.send,objects:mappings,executors:new Map()}):null;
  return sessions(feed,site.rp,site.clientId,async login=>{
    const local=site.links.get(login.claims.sub)?.local_id;
    requireState(local && (source!=='lode' || site.local_id===local));
    const user=await adapter.signIn(site,login);
    return {local,user};
  },async({local,user},actor,row,live)=>{
    const {ref}=row;
    if(source==='potask'){
      const task=await user.run('task.get',{task_id:ref});
      requireState(task.id===ref && task.assignee_id===local && integer(task.revision));
      return {type:'task',revision:task.revision};
    }
    if(source==='lode'){
      const target=mappings.get(ref);
      requireState(target && target.depot===feed.localProject && target.depot===row.depot &&
        target.branch===row.branch && target.path===row.path && target.revision===Number(row.rev));
      const entry=await lode.read(user.token,ref,target);
      requireState(entry.path===target.path && entry.revision===target.revision && integer(entry.revision));
      return {type:'revision',revision:entry.revision};
    }
    if(source==='smelter'){
      const {event,attempt,run,sha256,size}=await user.run('head',{channel:ref});
      requireState(event===row.native && integer(size) && live());
      const part=await user.run('package',{channel:ref,event,attempt,run,sha256,offset:0});
      requireState(part.size===size && part.hex.length>0);
      return {type:'build',size};
    }
    requireState(source==='shnir' && ref==='summary');
    const result=await user.run('summary');
    requireState(Array.isArray(result.items) && result.items.length>0 && result.items.length<=4);
    const items=result.items.map(({severity,count})=>{
      requireState(['info','warning','error','fatal'].includes(severity) && integer(count));
      return {severity,count};
    });
    requireState(new Set(items.map(i=>i.severity)).size===items.length);
    return {type:'summary',items};
  });
}
