// The operator owns this process, its private pipe, enrollment digests and ACLs.
// A client receives only its own session. No shared key is an account proof.
import {createHash,randomUUID} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';

function check(value) {
  if(!value) throw Object.assign(Error('Smelter access denied'),{code:'denied'});
}
const operations=new Map([
  ['runs',['runs.read','limit','offset']],
  ['report',['runs.read','run','attempt']],
  ['diagnostics',['runs.read','run','attempt']],
  ['log',['logs.read','run','attempt','offset']],
  ['head',['channel.package','channel']],
  ['package',['channel.package','channel','event','run','attempt','sha256','offset']],
  ['start',['build.start','request_id']],
  ['cancel',['build.cancel','run','attempt']],
  ['retry',['build.retry','pipeline','request_id']],
  ['publish',['build.publish','run','attempt','sha256','channel','expected_id','request_id','confirm']]
]);

function target(project,op,body) {
  const [operation,...fields]=operations.get(op)??[];
  check(operation && body && Object.getPrototypeOf(body)===Object.prototype &&
    same(Object.keys(body).sort(),fields.sort()));
  for(const name of fields) {
    const v=body[name];
    if(['limit','offset'].includes(name)) check(Number.isSafeInteger(v) && v>=0);
    else if(name==='confirm') check(v===true);
    else if(['attempt','expected_id'].includes(name) && op==='cancel' && v===null) continue;
    else if(name==='expected_id' && v===null) continue;
    else check(typeof v==='string' && v.length>0 && v.length<=128);
  }
  if(fields.includes('channel')) check(['qa','release-candidate'].includes(body.channel));
  return operation==='channel.package' ? {operation,object_type:'channel',object_id:body.channel} :
    {operation,object_type:'project',object_id:project};
}

export function bridge({installation,call,accounts}) {
  const people=structuredClone(accounts),proofs=new Map(),executors=new Map();
  let epoch=0;
  function identify(code) {
    check(typeof code==='string' && /^[a-f0-9]{64}$/.test(code));
    const hash=createHash('sha256').update(code).digest('hex');
    const found=[...people].filter(([,p])=>p.digest===hash);
    check(found.length===1);
    const [[local_id,person]]=found;
    delete person.digest;
    proofs.set(local_id,Date.now()+300000);
    return local_id;
  }
  async function link(local_id,subject) {
    check(proofs.get(local_id)>Date.now());
    proofs.delete(local_id);
    check((await call({op:'link',installation,local_id,subject,project:people.get(local_id).project})).ok);
  }
  async function mode(mode,pilot=[]) {
    proofs.clear();
    epoch++;
    check((await call({op:'mode',installation,mode,pilot})).ok);
  }
  async function signIn(site,login) {
    const {client,project,local_project}=site;
    const {accessToken,claims}=login;
    const actor=claims.sub,local_id=site.links.get(actor)?.local_id;
    const person=people.get(local_id),session=epoch;
    check(installation===site.installation && person?.project===local_project &&
      (await site.rp.userinfo(accessToken)).sub===actor);
    const pins=new Set(client.state().assignments.map(a=>JSON.stringify([a.request_id,a.version])));
    let active=true;
    async function run(op,args={}) {
      const body=structuredClone(args);
      const t=target(local_project,op,body);
      check(person.rights.includes(t.operation) && (!body.channel || person.channels.includes(body.channel)));
      const match=a=>a.local_id===local_id && a.local_project===local_project && a.project_id===project &&
        a.principal_id===actor && Object.keys(t).every(k=>a[k]===t[k]) &&
        pins.has(JSON.stringify([a.request_id,a.version]));
      const deadline=Math.min(Date.now()+5000,claims.exp*1000);
      const current=()=>active && session===epoch && site.client===client && Date.now()<deadline &&
        client.state().assignments.some(match);
      check(current() && await client.check({...t,principal_id:actor,local_id,project_id:project,
        access_token:accessToken}) && current());
      const result=await call({...body,op,actor,local_id,kind:'human',installation,project:local_project,deadline});
      check(current());
      return result;
    }
    async function* stream(op,fields) {
      check(op==='log' || op==='package');
      const bound=structuredClone(fields);
      let offset=0;
      do {
        const {hex,size}=await run(op,{...bound,offset});
        const bytes=Buffer.from(hex,'hex');
        check(bytes.length<=8192 && offset+bytes.length<=size);
        if(!bytes.length) break;
        offset+=bytes.length;
        yield bytes;
        if(offset===size) break;
      } while(true);
    }
    return {run,stream,logout(){active=false;}};
  }

  // This mapping belongs to the operator. A Smelter worker enrollment alone
  // never registers an executor, and an executor cannot present an OIDC cookie.
  function assign(id,config) {
    check(!executors.has(id));
    executors.set(id,structuredClone(config));
  }
  async function machine(site,{proof,continuation,prepare}) {
    const input=structuredClone(proof),next=structuredClone(continuation);
    const p=JSON.parse(Buffer.from(input.payload,'base64url'));
    const e=executors.get(p.executor_id);
    const op=({ 'runs.read':'runs','channel.package':'package','build.start':'start' })[p.operation];
    const project=site.local_project,session=epoch;
    check(e && op && p.installation===installation && installation===site.installation &&
      p.project_id===site.project && e.project===project && e.operations.includes(p.operation) &&
      p.action==='reserve' && (e.kind!=='builder' || e.channel===p.object_id));
    const fields=op==='start'?{request_id:p.request_id}:structuredClone(p.params);
    if(op==='start') check(same(p.params,{}));
    const t=target(project,op,fields);
    check(Object.keys(t).every(k=>t[k]===p[k]));
    const begin=Date.now();
    const d=await site.send({action:'machine',proof:input});
    check(d.ok && same(d.payload,p) && d.kind===e.kind && d.owner_id===e.owner &&
      d.generation===p.generation && d.decision_id && d.ttl_ms>0 && d.ttl_ms<=5000);
    const decision_id=d.decision_id,request_id=p.request_id;
    async function report(outcome,receipt_id) {
      const message={action:'machine-result',request_id,decision_id,outcome,receipt_id};
      try {check((await site.send(message)).ok);}
      catch {check((await site.send(message)).ok);}
    }
    let deadline;
    try {
      if(prepare) await prepare();
      const start=Date.now();
      check(start>=begin && start<begin+d.ttl_ms && session===epoch);
      const live=await site.send({action:'machine',proof:next});
      check(live.ok && same(live.payload,{...p,action:'continue'}) && live.ttl_ms>0 && live.ttl_ms<=5000 &&
        ['decision_id','owner_id','job_id','kind','generation'].every(k=>live[k]===d[k]));
      deadline=start+live.ttl_ms;
      check(session===epoch && Date.now()>=start && Date.now()<deadline);
    } catch(error) {
      await report('cancelled',decision_id);
      throw error;
    }
    const request={...fields,actor:p.executor_id,kind:d.kind,project,installation,op,decision_id,deadline};
    let result;
    // A lost response is ambiguous. A submission may only retry using its
    // original deadline and the atomic ID in psina_jobs, never a new command.
    try {result=await call(request);}
    catch(error) {
      if(op!=='start' || Date.now()>=deadline || session!==epoch) throw error;
      result=await call(request);
    }
    const receipt_id=result.pipeline??decision_id;
    await report('completed',receipt_id);
    check(session===epoch && Date.now()<deadline);
    return {decision_id,receipt_id,result};
  }
  return {identify,link,mode,signIn,assign,machine};
}
