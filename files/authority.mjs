import { createTransport } from '../examples/adapter/transport.mjs';

const kinds = Object.freeze({
  'file.upload': 'project', 'file.read': 'file',
  'share.create': 'file', 'share.revoke': 'share'
});
const id = value => typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/.test(value);
const uuid = value => typeof value === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value);
function requireAccess(ok) {
  if (!ok) throw new Error('denied');
}

// There is no positive decision cache. A receipt acknowledges that this
// service understands the assignment and enforces the online policy only.
export function createAuthority({ origin, installation, project, cert, key, ca }) {
  requireAccess(id(project) && id(installation));
  const post = createTransport({ origin, installation, cert, key, ca });
  async function send(body) {
    try { return await post(body); }
    catch (error) { throw new Error(error.status === 403 ? 'denied' : 'unavailable'); }
  }
  async function decide({ accessToken, actor, operation, owner, recipient }) {
    requireAccess(id(actor) && typeof accessToken === 'string' && /^[a-zA-Z0-9_-]{43}$/.test(accessToken));
    const body = { action:'files-check', access_token:accessToken, principal_id:actor, project_id:project, operation };
    if (operation !== 'session' && operation !== 'recipients') {
      requireAccess(Object.hasOwn(kinds, operation) && id(owner));
      body.owner = owner;
      if (operation === 'share.create' || operation === 'file.read') {
        requireAccess(id(recipient) && owner !== recipient);
        body.recipient = recipient;
      }
      requireAccess(actor === (operation === 'file.read' ? recipient : owner));
    }
    const start = performance.now();
    const answer = await send(body);
    const elapsed = performance.now() - start;
    if (elapsed >= 5000) throw new Error('unavailable');
    requireAccess(answer?.allowed === true && answer.ttl_ms === 0);
    const { checkedAt, expiresAt, generation } = answer;
    requireAccess(Number.isSafeInteger(checkedAt) && Number.isSafeInteger(expiresAt) &&
      expiresAt > checkedAt + elapsed && typeof generation === 'string' && /^[0-9a-f]{64}$/.test(generation));
    if (operation === 'recipients') {
      requireAccess(Array.isArray(answer.recipients));
      return answer.recipients.map(({id:subject, name}) => {
        requireAccess(id(subject) && subject !== actor && typeof name === 'string');
        return {id:subject, name};
      });
    }
    const result = {checkedAt, expiresAt, generation};
    if (operation === 'session') {
      requireAccess(typeof answer.name === 'string' && answer.name.length > 0);
      result.name = answer.name;
      requireAccess(typeof answer.linked==='boolean' && (answer.attempt===null || uuid(answer.attempt)));
      result.linked = answer.linked;
      result.attempt = answer.attempt;
    }
    return result;
  }
  async function check(input) {
    requireAccess(input?.operation === 'session' || Object.hasOwn(kinds, input?.operation));
    return decide(input);
  }
  check.recipients = ({accessToken,actor}) => decide({accessToken,actor,operation:'recipients'});
  check.probe = async () => { requireAccess((await send({action:'probe'}))?.ok === true); };
  check.prove = async ({accessToken,actor,id:link,challenge}) => {
    const identity=await check({accessToken,actor,operation:'session'});
    requireAccess(!identity.linked && identity.attempt===link);
    requireAccess(uuid(link) && typeof challenge === 'string' && challenge.length > 0);
    requireAccess((await send({action:'prove',id:link,challenge,local_id:actor,method:'interactive'}))?.ok === true);
  };
  check.activate = async ({accessToken,actor,id:link,receiptId}) => {
    const identity=await check({accessToken,actor,operation:'session'});
    requireAccess(identity.linked || identity.attempt===link);
    requireAccess(uuid(link) && uuid(receiptId));
    const reply = await send({action:'activate',id:link,receipt_id:receiptId,local_id:actor});
    requireAccess(reply?.ok === true && reply.local_id === actor && reply.receipt_id === receiptId);
  };

  function supported(a) {
    return a.project_id === project && a.local_project === project && a.object_id === project &&
      id(a.principal_id) && a.local_id === a.principal_id &&
      Object.hasOwn(kinds,a.operation) && a.object_type === kinds[a.operation] && a.local_role === a.operation;
  }
  async function synchronize() {
    for (let i=0; i<8; i++) {
      const state = await send({action:'snapshot'});
      requireAccess(state?.schema_version === 1 && state.installation === installation && state.mode === 'managed' &&
        Array.isArray(state.pending) && Array.isArray(state.assignments) && state.snapshot === true);
      const {event_id, sequence, generation} = state;
      if (event_id === null) {
        requireAccess(!state.pending.length && state.assignments.every(supported));
        return;
      }
      requireAccess(uuid(event_id) && Number.isSafeInteger(sequence) && Number.isSafeInteger(generation));
      const results = state.pending.map(({request_id, version, action, removal}) => {
        requireAccess(id(request_id) && Number.isSafeInteger(version) && (action === 'revoke' || action === 'apply'));
        const rows = state.assignments.filter(a => a.request_id === request_id);
        if (action === 'revoke') {
          requireAccess(!rows.length);
          return {request_id,version,outcome:'revoked'};
        }
        const ok = removal === true ? !rows.length : removal === false && rows.length > 0 &&
          rows.every(a => a.version === version && a.principal_id === rows[0].principal_id && supported(a));
        return {request_id,version,outcome:ok ? 'confirmed' : 'unsupported'};
      });
      requireAccess(state.assignments.every(a => supported(a) ||
        results.some(r => r.request_id === a.request_id && r.outcome === 'unsupported')));
      requireAccess((await send({action:'ack',event_id,sequence,generation,results}))?.ok === true);
    }
    throw new Error('unavailable');
  }
  let running;
  check.sync = () => running ??= synchronize().finally(() => { running=undefined; });
  return check;
}
