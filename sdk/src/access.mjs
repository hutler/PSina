import {Store,digest,text} from '../vendor/examples/adapter/store.mjs';
import {createTransport} from '../vendor/examples/adapter/transport.mjs';
import {identifier as id} from '../vendor/activity/contract.mjs';

const uuid=s=>typeof s==='string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(s);
const positive=n=>Number.isSafeInteger(n) && n>0;
const position=s=>Number.isSafeInteger(s?.sequence) && s.sequence>=0 && positive(s.generation);
const exact=(v,keys)=>v && Object.keys(v).length===keys.length && keys.every(k=>Object.hasOwn(v,k));
const tuple=['principal_id','local_id','project_id','object_type','object_id','operation'];
const rowFields=['request_id','version','local_project','local_role','expires_at',...tuple];
const operations=Object.freeze({'article.read':'article','file.upload':'project','file.read':'file',
  'share.create':'file','share.revoke':'share'});
const validTarget=r=>[r.principal_id,r.project_id,r.object_id].every(id) && text(r.local_id) &&
  Object.hasOwn(operations,r.operation) && operations[r.operation]===r.object_type;
function need(value){if(!value)throw Error('access_denied');}
function acceptsRow(test,row){
  try{return test(Object.freeze({...row}))===true;}
  catch{return false;}
}
function plan(frame,project,accepts){
  const groups=new Map(),done=new Set(),unsupported=new Set();
  for(const row of frame.assignments){
    need(exact(row,rowFields) && id(row.request_id) && positive(row.version) &&
      [row.local_project,row.local_role,row.object_type,row.operation].every(text) &&
      typeof row.expires_at==='string' && /(?:Z|[+-]\d\d:\d\d)$/.test(row.expires_at) &&
      Number.isFinite(Date.parse(row.expires_at)));
    const first=groups.get(row.request_id);
    if(first)need(first.version===row.version && first.principal_id===row.principal_id &&
      first.local_id===row.local_id && first.local_project===row.local_project && first.project_id===row.project_id);
    groups.set(row.request_id,row);
    if(row.project_id!==project || !validTarget(row) || !acceptsRow(accepts,row))unsupported.add(row.request_id);
  }
  const results=frame.pending.map(item=>{
    const {action,request_id,version,removal}=item;
    need(id(request_id) && positive(version) && !done.has(request_id));
    done.add(request_id);
    const row=groups.get(request_id);
    if(action==='revoke'){
      need(!row && exact(item,['action','request_id','version']));
      return {request_id,version,outcome:'revoked'};
    }
    need(action==='apply' && exact(item,['action','request_id','version','removal']) &&
      removal===!row && (!row || row.version===version));
    return {request_id,version,outcome:unsupported.has(request_id)?'unsupported':'confirmed'};
  });
  // Never claim a confirmed assignment that this build cannot enforce.
  for(const request of unsupported)need(done.has(request));
  return {results,assignments:frame.assignments.filter(r=>!unsupported.has(r.request_id))};
}

// M17 begins in managed mode. There is no standalone inventory transition
// and no offline grace period. Reuse M06's durable SQLite receipt store.
export function bindAccess({installation,project,file,accepts,authorize},post){
  need(id(installation) && id(project) && typeof accepts==='function' && typeof authorize==='function');
  const store=new Store({file,installation,users:[]});
  try{
    if(store.fresh)store.change(s=>Object.assign(s,{project,mode:'managed',reconcile:true}));
    const saved=store.read();
    need(saved.project===project && saved.mode==='managed');
  }catch{store.close();throw Error('access_storage');}
  let ready=false,closed=false,running,epoch=0;
  const state=()=>{
    need(!closed);
    const {generation,sequence,pendingAck,assignments}=store.read();
    return {installation,project,generation,sequence,pendingAck:!!pendingAck,reconcile:!ready,assignments};
  };
  function fence(observed){
    ready=false;
    epoch++;
    store.change(s=>{
      s.reconcile=true;
      if(position(observed)){
        s.seenSequence=Math.max(s.seenSequence??0,observed.sequence);
        s.seenGeneration=Math.max(s.seenGeneration??0,observed.generation);
      }
    });
  }
  async function send(body){
    need(!closed);
    let response;
    try{response=await post(structuredClone(body));}
    catch(e){throw Error(e?.status===403?'access_denied':'access_unavailable');}
    need(!closed);
    return response;
  }
  async function receipt(ack){
    let reply;
    try{reply=await send(ack);}
    catch(e){
      // Only a definitive rejection can supersede an unacknowledged
      // receipt. Confirm the new position with a fresh authenticated cut.
      if(closed || e.message!=='access_denied')throw e;
      store.change(s=>{s.pendingAck=null;});
      return;
    }
    need(reply?.ok===true);
    store.change(s=>{s.pendingAck=null;});
  }
  async function pull(){
    need(!closed);
    fence();
    const pending=store.read().pendingAck;
    if(pending)await receipt(pending);
    for(let i=0;i<8;i++){
      const frame=await send({action:'snapshot'});
      const local=store.read();
      need(position(frame) && frame.schema_version===1 && frame.installation===installation &&
        frame.mode==='managed' && frame.snapshot===true && frame.inventory_id===null &&
        Array.isArray(frame.pilot) && !frame.pilot.length &&
        Array.isArray(frame.assignments) && Array.isArray(frame.pending) &&
        (uuid(frame.event_id) || (frame.event_id===null && !frame.pending.length)) &&
        frame.sequence>=Math.max(local.sequence,local.seenSequence??0) &&
        frame.generation>=Math.max(local.generation,local.seenGeneration??0));
      const {sequence,generation,event_id}=frame;
      const {assignments,results}=plan(frame,project,accepts);
      const hash=digest(frame);
      const old=event_id && store.receipt(event_id);
      const ack=event_id && {action:'ack',event_id,sequence,generation,results};
      if(old)need(old.digest===hash && digest(old.ack)===digest(ack));
      store.change(s=>{
        if(ack && !old)store.remember(hash,ack);
        Object.assign(s,{assignments,sequence,generation,pendingAck:ack,reconcile:!!ack});
      });
      if(ack)await receipt(ack);
      else{
        ready=true;
        return state();
      }
    }
    throw Error('access_not_converged');
  }
  function sync(){
    return running??=pull().catch(e=>{
      throw Error(e.message==='access_unavailable'?'access_unavailable':'access_denied');
    }).finally(()=>{running=undefined;});
  }
  function live(s,input){
    return ready && !closed && !s.pendingAck && !s.reconcile && s.assignments.some(row=>
      tuple.every(field=>row[field]===input[field]) && Date.parse(row.expires_at)>Date.now() &&
      acceptsRow(accepts,row) && acceptsRow(authorize,row));
  }
  async function check(input){
    try{
      const question={...input};
      if(!ready || closed || !exact(question,[...tuple,'access_token']) ||
        !validTarget(question) || question.project_id!==project ||
        typeof question.access_token!=='string' || !/^[a-zA-Z0-9_-]{43}$/.test(question.access_token))return false;
      const local=store.read(),version=epoch;
      if(!live(local,question))return false;
      const {sequence,generation}=local;
      const reply=await send({action:'check',...question,sequence,generation});
      if(closed || epoch!==version)return false;
      if(reply?.sequence!==sequence || reply?.generation!==generation){
        fence(reply);
        return false;
      }
      return reply.allowed===true && reply.ttl_ms===0 && reply.read===false && live(store.read(),question);
    }catch{return false;}
  }
  async function probe(){
    const reply=await send({action:'probe'});
    need(reply?.ok===true);
    return {ok:true};
  }
  async function prove({id,challenge,local_id}){
    need(uuid(id) && typeof challenge==='string' && /^[a-f0-9]{64}$/.test(challenge) && text(local_id));
    const reply=await send({action:'prove',id,challenge,local_id,method:'interactive'});
    need(reply?.ok===true && reply.id===id);
    return {ok:true,id};
  }
  async function activate({id,local_id,receipt_id}){
    need(uuid(id) && uuid(receipt_id) && text(local_id));
    const reply=await send({action:'activate',id,local_id,receipt_id});
    need(reply?.ok===true && reply.id===id && reply.local_id===local_id &&
      reply.receipt_id===receipt_id && uuid(reply.link_id));
    return {ok:true,id,local_id,receipt_id,link_id:reply.link_id};
  }
  function close(){
    if(!closed){closed=true;ready=false;epoch++;store.close();}
  }
  return Object.freeze({probe,prove,activate,state,sync,check,close});
}

export function createAccess(options){
  try{return bindAccess(options,createTransport(options));}
  catch{throw Error('access_configuration');}
}
