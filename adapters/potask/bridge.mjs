// Trusted server-side embedding. Only give an authenticated user the
// operation closure returned by signIn. Keep the product pipe private.
import {randomUUID} from 'node:crypto';

export function check(value) {
  if(!value) throw Object.assign(Error('POTaskUHA access denied'),{code:'denied'});
}

const reads=new Set(['task.get','task.list','task.search','attachment.get']);
const allowed=new Map([
  ['task.get',['task_id']], ['task.list',[]], ['task.search',['q','suggest']],
  ['attachment.get',['task_id','attachment_id','preview']],
  ['task.transition',['task_id','status','reason','expected_revision','idempotency_key']],
  ['proposal.decide',['task_id','proposal_id','decision','reason']]
]);

export function bridge({installation,call,team_id}) {
  let epoch=0;
  const proofs=new Map();
  async function identify(token) {
    const {local_id}=await call('identify',{installation,token});
    check(typeof local_id==='string' && local_id);
    for(const [id,p] of proofs) if(p.until<=Date.now()) proofs.delete(id);
    check(proofs.size<1024);
    proofs.set(local_id,{token,until:Date.now()+300000});
    return local_id;
  }
  async function link(local_id,subject) {
    const proof=proofs.get(local_id);
    proofs.delete(local_id);
    check(proof && proof.until>Date.now());
    const r=await call('link',{installation,local_id,subject,token:proof.token});
    check(r.ok && r.local_id===local_id && r.subject===subject);
  }
  async function mode(mode,pilot=[]) {
    proofs.clear();
    epoch++;
    const r=await call('mode',{installation,mode,pilot});
    check(r.ok && r.mode===mode);
  }
  async function signIn(site,login) {
    const {client,rp,project,local_project,links,clientId,issuer}=site;
    const {accessToken,claims}=login;
    const subject=claims.sub;
    const local_id=links.get(subject)?.local_id;
    const start=epoch;
    // login must be the verified result of this registered web client's finish().
    // userinfo alone identifies the person, not the intended client.
    check(local_id && site.installation===installation && issuer && claims.iss===issuer &&
      clientId && claims.azp===clientId && typeof claims.sid==='string' && claims.sid &&
      Number.isSafeInteger(claims.exp) && (await rp.userinfo(accessToken)).sub===subject);
    const target={object_type:'team',object_id:team_id,operation:'team.tasks'};
    const belongs=r=>r.principal_id===subject && r.local_id===local_id && r.project_id===project &&
      r.local_project===local_project && Object.entries(target).every(([k,v])=>r[k]===v);
    const pin=r=>JSON.stringify([r.request_id,r.version]);
    // A login belongs to one open adapter. Its cached assignment IDs cannot
    // be carried over to a fresh client, even when it reopens the same store.
    function assignments() {
      if(!client || site.client!==client) return [];
      try {
        const state=client.state();
        return state.reconcile || state.pendingAck ? [] : state.assignments;
      } catch {
        // A stopped adapter has already closed SQLite. Fail like a missing grant.
        return [];
      }
    }
    const initial=new Set(assignments().filter(belongs).map(pin));
    const expires=Math.min(claims.exp*1000,Date.now()+300000);
    let active=true;
    async function authorize(until=Math.min(expires,Date.now()+5000)) {
      const current=()=>active && epoch===start && Date.now()<until &&
        site.issuer===issuer && site.clientId===clientId && site.installation===installation &&
        site.project===project && site.local_project===local_project && site.links.get(subject)?.local_id===local_id &&
        assignments().some(r=>belongs(r) && initial.has(pin(r)));
      try {
        check(current() && await client.check({...target,principal_id:subject,local_id,project_id:project,
          access_token:accessToken})===true && current());
      } catch {
        active=false;
        check(false);
      }
      return until;
    }
    await authorize();
    return {
      logout(){active=false;},
      async run(op,fields={}) {
        const input=structuredClone(fields);
        const keys=allowed.get(op);
        check(keys && Object.getPrototypeOf(input)===Object.prototype &&
          Object.keys(input).every(k=>keys.includes(k)));
        const expires_at_ms=await authorize();
        const result=await call(op,{...input,installation,local_id,subject,project_id:local_project,
          team_id,expires_at_ms,request_id:randomUUID()});
        // A revocation may race the local read. Reuse its original deadline.
        // Do not turn a committed mutation into a retryable failure.
        if(reads.has(op)) await authorize(expires_at_ms);
        return result;
      }
    };
  }
  return {identify,link,mode,signIn};
}
