// The product owns its DB, active sessions and outbox. The workspace holds
// only its own journal and a mutually authenticated client for each mapping.
import {createServer,request,Agent} from 'node:https';
import {checkServerIdentity} from 'node:tls';
import {createHash,randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {isDeepStrictEqual} from 'node:util';
import {decodeBatch,identifier,requireValid as need,validateBinding} from './contract.mjs';

const nonce=()=>randomBytes(32).toString('hex');
const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=payload=>hash(JSON.stringify(payload));
const key=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
const tls={minVersion:'TLSv1.3',rejectUnauthorized:true};
async function read(stream){
  const parts=[];
  let size=0;
  for await(const part of stream){
    need((size+=part.length)<=1048576);
    parts.push(part);
  }
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}
export async function listenSource({feed,product,outbox,host,port,cert,key:privateKey,ca,clientFingerprint}){
  const binding=validateBinding(feed.binding);
  need(key(clientFingerprint) && host && Number.isInteger(port));
  const tickets=new Map();
  let snapshot,relaying,closed=false;
  async function relay(){
    if(!relaying)relaying=feed.relay(outbox).finally(()=>{relaying=null;});
    return relaying;
  }
  function prune(){
    const now=Date.now();
    for(const [id,t] of tickets)if(t.until<=now)tickets.delete(id);
    if(snapshot && snapshot.until<=now)snapshot=null;
  }
  const timer=setInterval(()=>{prune();void relay().catch(()=>{});},1000);
  timer.unref();
  const generation=person=>product.generation?.(person)??1;
  async function dispatch({op,scope,payload}){
    need(isDeepStrictEqual(scope,binding));
    prune();
    switch(op){
      case 'poll':{
        await relay();
        const state=outbox.status(binding);
        if(!state.stream)return {events:[]};
        if(!state.reconcile && !payload.reset)return {events:outbox.pending(binding)};
        const {rows,...header}=outbox.snapshot(binding);
        const id=nonce();
        snapshot={id,rows,until:Date.now()+60000,header};
        return {id,header,count:rows.length};
      }
      case 'chunk':{
        const {id,offset}=payload;
        need(snapshot && snapshot.id===id && Number.isSafeInteger(offset) && offset>=0);
        return snapshot.rows.slice(offset,offset+100);
      }
      case 'ack':{
        if(payload.id){
          need(snapshot && snapshot.id===payload.id && payload.receipt.stream===snapshot.header.stream &&
            payload.receipt.sequence===snapshot.header.sequence);
          const state=outbox.confirmSnapshot(binding,payload.receipt);
          snapshot=null;
          return state;
        }
        return outbox.ack(binding,payload.receipt);
      }
      case 'challenge':{
        const {person,session,batch,operation}=payload;
        need(identifier(person) && key(session) && key(batch) && ['read','open','view'].includes(operation));
        need(tickets.size<2048);
        const id=nonce();
        tickets.set(id,{person,session,operation,batch,generation:generation(person),until:Date.now()+30000});
        return {id};
      }
      case 'resolve':{
        const {id,person,session,operation,events}=payload;
        const proof=tickets.get(id);
        tickets.delete(id);
        const live=()=>proof && proof.until>Date.now() && proof.generation===generation(person);
        need(live() && proof.person===person && proof.session===session &&
          proof.operation===operation && proof.batch===digest(events));
        const batch=decodeBatch(Buffer.from(JSON.stringify(events)),binding);
        need(operation==='read'||batch.length===1);
        const signal=AbortSignal.timeout(1000);
        const result=operation==='view'?await product.view({binding,person,event:batch[0],signal}):
          await product.resolve({binding,person,events:batch,operation,signal});
        need(!signal.aborted && live());
        return result;
      }
      default:throw Error('invalid_activity');
    }
  }
  const server=createServer({...tls,cert,key:privateKey,ca,requestCert:true,requestTimeout:5000,
    headersTimeout:4000,maxHeaderSize:4096},async(req,res)=>{
    const headers={'Cache-Control':'no-store','Content-Type':'application/json'};
    try{
      need(!closed && req.socket.authorized && hash(req.socket.getPeerCertificate().raw)===clientFingerprint);
      need(req.method==='POST' && req.url==='/activity/v1' && req.headers['content-type']==='application/json');
      const value=await dispatch(await read(req));
      const body=JSON.stringify(value);
      need(Buffer.byteLength(body)<=1048576);
      res.writeHead(200,headers).end(body);
    }catch{res.writeHead(403,headers).end('{}');}
  });
  server.maxConnections=128;
  server.setTimeout(5000,s=>s.destroy());
  try{server.listen(port,host);await once(server,'listening');}
  catch(error){clearInterval(timer);throw error;}
  return {port:server.address().port,async close(){
    closed=true;
    clearInterval(timer);
    tickets.clear();
    const done=new Promise(resolve=>server.close(resolve));
    server.closeAllConnections();
    await done;
    await relaying?.catch(()=>{});
  }};
}

export function remoteSource({origin,binding:config,cert,key:privateKey,ca,serverFingerprint}){
  const binding=validateBinding(config);
  const target=new URL(origin);
  need(target.protocol==='https:' && target.origin===origin && key(serverFingerprint));
  const agent=new Agent({keepAlive:true,maxSockets:32,maxCachedSessions:0});
  function post(op,payload,signal=AbortSignal.timeout(5000)){
    return new Promise((ok,fail)=>{
      const req=request(origin+'/activity/v1',{...tls,method:'POST',agent,cert,key:privateKey,ca,signal,
        checkServerIdentity:(name,leaf)=>checkServerIdentity(name,leaf)||
          (hash(leaf.raw)===serverFingerprint?undefined:Error('wrong_source')),
        headers:{'Content-Type':'application/json'}},async res=>{
        try{
          const body=await read(res);
          need(res.statusCode===200);
          ok(body);
        }catch{fail(Error('unavailable'));}
      });
      req.on('error',()=>fail(Error('unavailable')));
      req.end(JSON.stringify({op,scope:binding,payload}));
    });
  }
  async function access({person,session,events,operation,signal}){
    const {id}=await post('challenge',{person,session,batch:digest(events),operation},signal);
    need(key(id));
    return post('resolve',{id,person,session,events,operation},signal);
  }
  async function pull(journal,reset=false){
    const chunk=await post('poll',{reset});
    let receipt;
    if(chunk.id){
      need(key(chunk.id) && Number.isSafeInteger(chunk.count) && chunk.count>=0 && chunk.count<=100000);
      const rows=[];
      while(rows.length<chunk.count){
        const part=await post('chunk',{id:chunk.id,offset:rows.length});
        need(Array.isArray(part) && part.length===Math.min(100,chunk.count-rows.length));
        rows.push(...part);
      }
      receipt=journal.apply(binding,{...chunk.header,rows});
    }else{
      need(Array.isArray(chunk.events));
      if(!chunk.events.length)return null;
      receipt=journal.accept(binding,chunk.events);
    }
    return post('ack',{id:chunk.id,receipt});
  }
  return {binding,pull,resolve:access,close:()=>agent.destroy(),
    path(event){
      if(binding.source==='wiki')return '/activity/'+event.object_id;
      return binding.source==='files'?'/shares/'+event.object_id:null;
    },
    view(input){return access({...input,operation:'view',events:[input.event]});}};
}
