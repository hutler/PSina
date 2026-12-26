// One product installation per file. Only a trusted product backend may call
// issue(), inventory() and revoke(). User actions go through local() or check().
import { randomUUID } from 'node:crypto';
import { Store, digest, requireValid, strings, text } from './store.mjs';
import { applyMode, changedMode, credential, inventoryFields, issue, managed } from './local.mjs';
export { createTransport } from './transport.mjs';

const natural = value => Number.isSafeInteger(value) && value >= 0;
const fields = ['principal_id','local_id','project_id','object_type','object_id','operation'];
const target = ['request_id','local_project','local_role', ...fields];
const reads = new Set(['path.read','revision.read','summary.read']);
const sameTarget = (a, b) => fields.every(key => a[key] === b[key]);
const instant = value => typeof value === 'string' && /(?:Z|[+-]\d\d:\d\d)$/.test(value) ? Date.parse(value) : NaN;
const supported = (callback, row) => {
  try { return callback(structuredClone(row)) === true; }
  catch { return false; }
};

function validate(frame, local) {
  requireValid(frame?.schema_version === 1 && frame.installation === local.installation &&
    natural(frame.sequence) && natural(frame.generation) &&
    typeof frame.snapshot === 'boolean' && (frame.event_id === null || text(frame.event_id)) &&
    ['standalone','pilot','managed'].includes(frame.mode) && strings(frame.pilot) &&
    frame.pilot.every(id => local.users.includes(id)) &&
    (frame.mode === 'pilot' ? frame.pilot.length > 0 : frame.pilot.length === 0) &&
    (frame.inventory_id === null || text(frame.inventory_id)) &&
    Array.isArray(frame.assignments) && Array.isArray(frame.pending) &&
    (frame.event_id || frame.pending.length === 0));
  frame.pilot.sort();
  const ids = new Set();
  for (const p of frame.pending) {
    requireValid(text(p.request_id) && natural(p.version) && p.version > 0 &&
      ['apply','revoke'].includes(p.action) && !ids.has(p.request_id));
    ids.add(p.request_id);
  }
  for (const row of frame.assignments) {
    requireValid(target.every(k => text(row[k])) && natural(row.version) && row.version > 0 &&
      Number.isFinite(instant(row.expires_at)) &&
      (row.installation_id === undefined || row.installation_id === local.installation));
  }
}

// An incompatible operation rejects that product request as a whole. A
// supported neighbouring request is independent, even for the same object.
function plan(frame, state, accepts, now) {
  const groups = new Map(), rejected = new Map();
  for (const row of frame.assignments) {
    if (!groups.has(row.request_id)) groups.set(row.request_id, []);
    groups.get(row.request_id).push(row);
    if (!state.users.includes(row.local_id) || instant(row.expires_at) <= now) rejected.set(row.request_id, 'denied');
    else if (!supported(accepts, row)) rejected.set(row.request_id, 'unsupported');
  }
  const results = frame.pending.map(({request_id, version, action, removal}) => {
    const rows = groups.get(request_id) || [];
    if (action === 'revoke') {
      groups.delete(request_id);
      return {request_id, version, outcome:'revoked'};
    }
    requireValid(rows.every(r => r.version === version));
    if (rows.length === 0 && removal !== true) rejected.set(request_id, 'denied');
    return {request_id, version, outcome:rejected.get(request_id) || 'confirmed'};
  });
  for (const id of rejected.keys()) groups.delete(id);
  return {assignments:[...groups.values()].flat(), results};
}

export class Adapter {
  #store;
  #post;
  #accepts;
  #authorize;
  #verifyRecovery;
  #now;
  #mono;
  #cache = new Map();
  #epoch = 0;
  #restart;
  #syncing;
  #timer;
  #closed = false;
  #previous;

  constructor(options) {
    const {post, accepts, authorize, verifyRecovery = () => false,
      now = Date.now, monotonic = now === Date.now ? () => performance.now() : now} = options;
    requireValid([post, accepts, authorize, verifyRecovery, now, monotonic].every(f => typeof f === 'function'));
    this.#post = post;
    this.#accepts = accepts;
    this.#authorize = authorize;
    this.#verifyRecovery = verifyRecovery;
    this.#now = now;
    this.#mono = monotonic;
    this.#store = new Store(options);
    this.#restart = !this.#store.fresh;
  }

  #flush() {
    this.#cache.clear();
    this.#epoch++;
  }

  #uncertain(observed) {
    this.#flush();
    this.#restart = true;
    if (!this.#closed) this.#store.change(s => {
      s.reconcile = true;
      // A newer position observed by check() or poll() survives a failed
      // snapshot and a process restart, even before that position is applied.
      if (natural(observed?.sequence) && natural(observed.generation)) {
        s.seenSequence = Math.max(s.sequence, s.seenSequence ?? 0, observed.sequence);
        s.seenGeneration = Math.max(s.generation, s.seenGeneration ?? 0, observed.generation);
      }
    });
  }

  state() {
    const s = this.#store.read();
    return {installation:s.installation, sequence:s.sequence, generation:s.generation,
      mode:s.mode, pilot:s.pilot, inventory_id:s.inventory_id, assignments:s.assignments,
      pendingAck:Boolean(s.pendingAck), reconcile:s.reconcile || this.#restart, ...inventoryFields(s, this.#now())};
  }

  issue(kind, localId, ttlMs = 3600000) {
    return this.#store.change(s => issue(s, kind, localId, this.#now(), ttlMs));
  }

  revoke(token) {
    return this.#store.change(s => {
      const row = credential(s, token);
      if (!row || row.revoked) return false;
      row.revoked = true;
      return true;
    });
  }

  local(token, localId) {
    if (this.#closed) return false;
    const s = this.#store.read();
    const row = credential(s, token);
    return Boolean(row && !row.revoked && row.local_id === localId && this.#now() < row.expires &&
      !s.reconcile && !s.modePending && !managed(s, localId));
  }

  async inventory(proof) {
    const created = this.#now();
    const ok = await this.#verifyRecovery(proof) === true;
    this.#store.recovery(created, ok);
    requireValid(ok);
    const s = this.#store.read();
    requireValid(!s.reconcile && !s.pendingAck);
    const values = inventoryFields(s, created);
    const body = {action:'inventory', inventory_id:randomUUID(), ...values, recovery_verified:true};
    const hash = digest(values);
    requireValid((await this.#post(structuredClone(body)))?.ok === true);
    this.#store.change(current => {
      requireValid(current.sequence === s.sequence && !current.reconcile &&
        digest(inventoryFields(current, this.#now())) === hash);
      current.inventory = {id:body.inventory_id, digest:hash, created};
    });
    return body;
  }

  async #ack(ack) {
    try {
      const reply = await this.#post(structuredClone(ack));
      requireValid(reply?.ok === true);
    } catch (error) {
      if (error?.status !== 403) throw error;
      this.#uncertain();
      this.#store.change(s => { s.pendingAck = null; });
      return false;
    }
    this.#store.change(s => { s.pendingAck = null; s.modePending = false; });
    return true;
  }

  async #pull() {
    const s = this.#store.read();
    if (s.pendingAck) await this.#ack(s.pendingAck);
    let snapshot = this.#restart || s.reconcile;
    // At most one extra snapshot for a gap or stale acknowledgement.
    for (let attempt = 0; attempt < 3; attempt++) {
      const local = this.#store.read();
      const request = snapshot ? {action:'snapshot'} :
        {action:'poll', sequence:local.sequence, generation:local.generation};
      let frame;
      try { frame = structuredClone(await this.#post(request)); }
      catch (error) {
        if (error?.status !== undefined) this.#uncertain();
        throw error;
      }
      let ack;
      try {
        validate(frame, local);
        const latest = this.#store.read();
        const stale = frame.generation < Math.max(local.generation, latest.seenGeneration ?? 0) ||
          frame.sequence < Math.max(local.sequence, latest.seenSequence ?? 0);
        if (!snapshot && (stale || frame.sequence > local.sequence + 1 ||
            frame.generation > local.generation + 1 || changedMode(local, frame))) {
          this.#uncertain(frame);
          snapshot = true;
          continue;
        }
        requireValid(!stale && (!snapshot || frame.snapshot) && (!changedMode(local, frame) || frame.event_id));
        if (frame.sequence !== local.sequence || frame.generation !== local.generation || frame.snapshot) this.#flush();
        const hash = digest({...frame, snapshot:false});
        const receipt = frame.event_id && this.#store.receipt(frame.event_id);
        if (receipt) {
          requireValid(receipt.digest === hash && frame.sequence === local.sequence);
          ack = receipt.ack;
          this.#store.change(s => { s.pendingAck = ack; s.reconcile = false; });
        } else {
          const {assignments, results} = plan(frame, local, this.#accepts, this.#now());
          if (frame.event_id) {
            ack = {action:'ack', event_id:frame.event_id, sequence:frame.sequence,
              generation:frame.generation, results};
          }
          this.#store.change(s => {
            applyMode(s, frame, this.#now());
            if (!ack && frame.snapshot) s.modePending = false;
            if (ack) this.#store.remember(hash, ack);
            if (digest(s.assignments) !== digest(assignments)) this.#flush();
            Object.assign(s, {assignments, sequence:frame.sequence, generation:frame.generation,
              pendingAck:ack || null, reconcile:false});
          });
        }
        this.#restart = false;
      } catch (error) {
        this.#uncertain();
        throw error;
      }
      if (!ack || await this.#ack(ack)) return {...this.state(), snapshot:frame.snapshot, results:ack?.results || []};
      snapshot = true;
    }
    throw new Error('Adapter reconciliation required');
  }

  sync() {
    if (this.#closed) return Promise.reject(new Error('Closed adapter'));
    if (!this.#syncing) this.#syncing = this.#pull().finally(() => { this.#syncing = null; });
    return this.#syncing;
  }

  start(interval = 1000, onError = () => {}) {
    requireValid(natural(interval) && interval > 0 && !this.#closed && !this.#timer && typeof onError === 'function');
    const pull = () => { if (!this.#syncing) this.sync().catch(onError); };
    this.#timer = setInterval(pull, interval);
    pull();
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    clearInterval(this.#timer);
    this.#flush();
    this.#store.close();
  }

  #clock() {
    const wall = this.#now(), mono = this.#mono();
    const previous = this.#previous;
    this.#previous = {wall, mono};
    if (!Number.isFinite(wall) || !Number.isFinite(mono) || (previous &&
        (wall < previous.wall || mono < previous.mono ||
          Math.abs((wall - previous.wall) - (mono - previous.mono)) > 60000))) {
      this.#flush();
      return null;
    }
    return {wall, mono};
  }

  #live(s, input, now) {
    if (s.reconcile || this.#restart || s.pendingAck || !managed(s, input.local_id)) return [];
    return s.assignments.filter(r => sameTarget(r, input) && instant(r.expires_at) > now &&
      supported(this.#accepts, r) && supported(this.#authorize, r));
  }

  async check(input) {
    // M06 is the human channel. Machines need a separate, online M07 proof.
    if (this.#closed || !input || !fields.every(k => text(input[k])) ||
        !text(input.access_token) || (input.kind !== undefined && input.kind !== 'human') ||
        Object.keys(input).some(k => ![...fields,'kind','access_token'].includes(k))) return false;
    const start = this.#clock();
    if (!start) return false;
    const local = this.#store.read();
    const grants = this.#live(local, input, start.wall);
    if (!grants.length) {
      this.#flush();
      return false;
    }
    const {generation, sequence, installation} = local;
    const question = {action:'check', access_token:input.access_token, generation, sequence};
    for (const field of fields) question[field] = input[field];
    const key = digest({installation, ...question});
    const epoch = this.#epoch;
    let answer, offline = false;
    try { answer = await this.#post({...question}); }
    catch (error) {
      if (error?.status !== undefined) {
        this.#flush();
        return false;
      }
      offline = true;
    }
    const finish = this.#clock();
    if (!finish || epoch !== this.#epoch || this.#closed) return false;
    const current = this.#live(this.#store.read(), question, finish.wall);
    if (!current.length) {
      this.#flush();
      return false;
    }
    if (offline) {
      const cached = this.#cache.get(key);
      return Boolean(cached && finish.wall < cached.until && finish.mono < cached.deadline &&
        current.some(row => cached.grants.includes(digest(row))));
    }
    if (answer?.sequence !== sequence || answer?.generation !== generation) {
      this.#uncertain(answer);
      return false;
    }
    if (answer.allowed !== true ||
        !natural(answer.ttl_ms) || typeof answer.read !== 'boolean' || answer.read !== reads.has(question.operation) ||
        (answer.read && answer.ttl_ms === 0)) {
      this.#flush();
      return false;
    }
    if (!answer.read) return true; // Writes have no cache lifetime.
    const max = Math.min(60000, answer.ttl_ms, ...grants.map(r => instant(r.expires_at) - start.wall));
    if (finish.wall >= start.wall + max || finish.mono >= start.mono + max) {
      this.#cache.delete(key);
      return false;
    }
    for (const [k,v] of this.#cache) if (finish.wall >= v.until || finish.mono >= v.deadline) this.#cache.delete(k);
    this.#cache.set(key, {until:start.wall + max, deadline:start.mono + max,
      grants:grants.map(digest)});
    return true;
  }
}
