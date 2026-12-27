// Private Shnir backend. Only the operation closure and results cross the
// application boundary. Neither upstream tokens nor local session IDs do.
import {randomUUID} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';

const denied=()=>Object.assign(Error('Shnir access denied'),{code:'denied'});
function requireAccess(ok) { if(!ok) throw denied(); }
async function safe(fn) {
  try { return await fn(); }
  catch { throw denied(); }
}

export function scopes(project) {
  return [
    {object_type:'summary',object_id:project,operation:'summary.read'},
    {object_type:'project',object_id:project,operation:'operator'},
    {object_type:'project',object_id:project,operation:'raw.read'},
  ];
}

// Opt in explicitly when mapping this local project. No legacy role implies it.
export function detailScope(project) {
  return {object_type:'project',object_id:project,operation:'detail.read'};
}

const inputs=new Map([['summary',[]],['search',['q']],['export',[]],
  ['dump',['event','file']],['attachment',['event','file']],['file',['event','file']]]);
const pin=r=>JSON.stringify([r.request_id,r.version,r.object_type,r.object_id,r.operation]);

export function bridge({installation,project,call}) {
  const [summary,operator,raw]=scopes(project);
  const scope={installation,project};
  let binding,proof,epoch=0;
  async function identify(key) {
    proof=null;
    const {actor}=await call('identify',{...scope,key});
    requireAccess(actor);
    proof={actor,key,until:Date.now()+300000};
    return actor;
  }
  async function link(actor,subject) {
    const saved=proof;
    proof=null;
    requireAccess(saved && saved.actor===actor && saved.until>Date.now());
    const ref={...scope,actor,subject};
    requireAccess((await call('link',{...ref,key:saved.key})).actor===actor);
    binding=ref;
  }
  async function mode(value,pilot=[]) {
    requireAccess(binding && (value!=='pilot' || same(pilot,[binding.actor])));
    epoch++;
    proof=null;
    requireAccess((await call('mode',{...binding,mode:value})).mode===value);
  }
  function context(site) {
    requireAccess(binding && site.installation===installation && site.local_project===project &&
      site.local_id===binding.actor && site.subject===binding.subject);
    return binding;
  }
  async function login(site,{claims,accessToken}) {
    const ref=context(site),client=site.client,version=epoch;
    requireAccess(claims.sub===ref.subject && claims.azp===site.clientId &&
      (await site.rp.userinfo(accessToken)).sub===ref.subject);
    const grants=()=>{
      requireAccess(version===epoch && site.client===client);
      const state=client.state();
      requireAccess(!state.pendingAck && !state.reconcile);
      return state.assignments.filter(r=>r.local_id===ref.actor && r.principal_id===ref.subject &&
        r.local_project===project && r.project_id===site.project && Date.parse(r.expires_at)>Date.now());
    };
    const initial=new Set(grants().map(pin));
    const expires=claims.exp*1000;
    async function check(targets) {
      // No offline read cache for this path, especially for raw data.
      const until=Math.min(expires,Date.now()+5000);
      for(const t of targets) {
        requireAccess(grants().some(r=>initial.has(pin(r)) && r.object_id===t.object_id &&
          r.object_type===t.object_type && r.operation===t.operation));
        requireAccess(await site.check(accessToken,t));
      }
      requireAccess(Date.now()<until);
      return until;
    }
    const start=await check([summary]);
    const opened=await call('sign-in',{...ref,request_id:randomUUID(),until:start,
      expires:claims.exp});
    requireAccess(opened.actor===ref.actor && opened.source==='psina' && opened.session);
    async function run(op,args={}) {
      return safe(async()=>{
        const fields=structuredClone(args),keys=inputs.get(op);
        requireAccess(keys && Object.getPrototypeOf(fields)===Object.prototype &&
          Object.keys(fields).length===keys.length && keys.every(k=>typeof fields[k]==='string'));
        const sensitive=op==='dump' || op==='attachment' || op==='file';
        const targets=sensitive?[summary,operator,raw]:[summary];
        const until=await check(targets);
        const result=await call(op,{...fields,...ref,session:opened.session,operator:sensitive,
          raw:sensitive,until,request_id:randomUUID()});
        requireAccess(Date.now()<until);
        if(sensitive) await check(targets);
        return result;
      });
    }
    function open(path) {
      return safe(()=>{
        const parts=/^\/api\/v1\/projects\/([\w.-]+)\/events\/([\w.-]+)\/attachments\/([\w.-]+)$/.exec(path);
        requireAccess(parts && parts[1]===project);
        return run('file',{event:parts[2],file:parts[3]});
      });
    }
    return {actor:opened.actor,source:opened.source,run,open};
  }

  // Only accept credentials from the server's OIDC rp.finish(). This separate
  // capability never opens a legacy driver session, even for an operator.
  async function loginDetail(site,credentials) {
    const ref=context(site),version=epoch;
    const {client,clientId,issuer,rp,project:projectId}=site;
    const {claims,accessToken}=credentials;
    const target=detailScope(project),expires=claims.exp*1000;
    const text=value=>typeof value==='string' && value.length>0;
    const human=value=>value.kind===undefined || value.kind==='human';
    requireAccess([installation,project,projectId,ref.actor,ref.subject,issuer,clientId,accessToken].every(text) &&
      human(credentials) && human(claims) && claims.sub===ref.subject &&
      claims.iss===issuer && claims.azp===clientId && (claims.aud===clientId || same(claims.aud,[clientId])) &&
      Number.isSafeInteger(claims.exp) && Date.now()<expires);

    function grants() {
      requireAccess(context(site)===ref && version===epoch && site.client===client && site.rp===rp &&
        site.clientId===clientId && site.issuer===issuer && site.project===projectId &&
        (site.kind===undefined || site.kind==='shnir') && Date.now()<expires);
      const state=client.state();
      requireAccess(state.installation===installation && !state.pendingAck && !state.reconcile &&
        (state.mode==='managed' || (state.mode==='pilot' && state.pilot.includes(ref.actor))));
      return state.assignments.filter(r=>human(r) && r.local_id===ref.actor && r.principal_id===ref.subject &&
        (r.installation_id===undefined || r.installation_id===installation) &&
        r.local_project===project && r.project_id===projectId && r.object_id===project &&
        r.object_type===target.object_type && r.operation===target.operation && r.local_role===target.operation &&
        text(r.request_id) && Number.isSafeInteger(r.version) && r.version>0 && Date.parse(r.expires_at)>Date.now());
    }
    const initial=new Set(grants().map(pin));
    const current=()=>requireAccess(grants().some(r=>initial.has(pin(r))));
    async function check() {
      current();
      // M06 validates the current session and assignment online. detail.read
      // is outside its cacheable read list, including during network outages.
      requireAccess(await client.check({kind:'human',access_token:accessToken,principal_id:ref.subject,
        local_id:ref.actor,project_id:projectId,...target})===true);
      current();
    }
    const info=await rp.userinfo(accessToken);
    requireAccess(human(info) && info.sub===ref.subject);
    await check();

    // Trusted Shnir server code must enforce the local ACL, verify the issue
    // belongs to this project and build a safe card in memory. Never stream or
    // publish data from readCard before the second check has succeeded.
    function withDetail(coordinates,readCard) {
      return safe(async()=>{
        requireAccess(same(coordinates,scope) && typeof readCard==='function');
        await check();
        const card=structuredClone(await readCard());
        await check();
        return card;
      });
    }
    return {actor:ref.actor,source:'psina',withDetail};
  }

  // The agent never receives a personal login. Accept one named tool, exactly
  // one mapped project and empty parameters, including on repeated requests.
  async function tool(site,name,fields,proof) {
    return safe(async()=>{
      const ref=context(site);
      requireAccess(name==='shnir_summary' && same(fields,{project}));
      const started=Date.now();
      const d=await site.send({action:'machine',proof});
      const p=d.payload;
      requireAccess(d.ok && d.kind==='agent' && d.owner_id===ref.subject && d.decision_id &&
        p.action==='reserve' && p.installation===installation && p.project_id===site.project &&
        p.operation===summary.operation && p.object_id===project && p.object_type==='summary' &&
        same(p.params,{}) && Number.isInteger(d.ttl_ms) && d.ttl_ms>0 && d.ttl_ms<=5000);
      const until=started+d.ttl_ms;
      requireAccess(Date.now()<until);
      const data=await call('agent.summary',{...ref,executor_id:p.executor_id,request_id:p.request_id,until});
      const ack=await site.send({action:'machine-result',request_id:p.request_id,
        decision_id:d.decision_id,outcome:'completed',receipt_id:randomUUID()});
      requireAccess(ack.ok && ack.late===false && Date.now()<until);
      return data;
    });
  }
  return {identify,link,mode,signIn:(site,credentials)=>safe(()=>login(site,credentials)),
    signInDetail:(site,credentials)=>safe(()=>loginDetail(site,credentials)),tool};
}
