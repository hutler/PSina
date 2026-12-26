// The executor signs reserve and continue separately. The product never
// receives its private key. Only PSina verifies signatures and reserves uses.
import { randomUUID } from 'node:crypto';
import { closeSync, existsSync, lstatSync, openSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';
import { digest, requireValid, text } from './store.mjs';
import { WorkGuard } from './work.mjs';

const positive = n => Number.isSafeInteger(n) && n > 0;
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const fields = ['executor_id','project_id','grant_id','object_type','object_id','operation'];

// Decode only for routing, replay protection and comparison with the
// authenticated server response. Decoded values alone never grant access.
function decode(proof, installation, action) {
  requireValid(proof && Object.keys(proof).length === 2 &&
    typeof proof.payload === 'string' && proof.payload.length <= 21846 &&
    typeof proof.signature === 'string' && /^[A-Za-z0-9_-]{86}$/.test(proof.signature));
  const raw = Buffer.from(proof.payload,'base64url');
  requireValid(raw.toString('base64url') === proof.payload && raw.length <= 16384);
  const p = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  requireValid(p?.action === action && p.installation === installation &&
    fields.every(k => text(p[k])) && positive(p.version) && positive(p.generation) &&
    typeof p.request_id === 'string' && uuid.test(p.request_id) &&
    typeof p.public_key === 'string' && /^[a-f0-9]{64}$/.test(p.public_key) &&
    p.params && typeof p.params === 'object' && !Array.isArray(p.params));
  return p;
}

function identity(answer, payload) {
  requireValid(answer?.ok === true && isDeepStrictEqual(answer.payload, payload) &&
    answer.generation === payload.generation && text(answer.decision_id) &&
    text(answer.job_id) && text(answer.owner_id) &&
    ['agent','service','builder'].includes(answer.kind));
  const {decision_id,job_id,owner_id,kind,generation} = answer;
  return {decision_id,job_id,owner_id,kind,generation};
}

function permitted(callback, payload, decision) {
  try {
    const result = callback(structuredClone(payload), {...decision});
    if (result instanceof Promise) result.catch(() => {});
    return result === true;
  }
  catch { return false; }
}

async function preparePart(prepare, index, signal) {
  if (signal.aborted) return false;
  const stopped = Promise.withResolvers();
  const abort = () => stopped.resolve(false);
  signal.addEventListener('abort', abort, {once:true});
  try {
    return await Promise.race([
      Promise.resolve(prepare(index, signal)).then(result => result !== false),
      stopped.promise
    ]);
  } catch { return false; }
  finally { signal.removeEventListener('abort', abort); }
}

export class MachineAdapter {
  #db;
  #installation;
  #post;
  #authorize;
  #current;
  #timers;
  #running = new Map();
  #reports = new Map();
  #guards = new Set();

  constructor({file,installation,post,authorize,current,
    now = () => performance.now(), schedule = setTimeout, cancel = clearTimeout}) {
    requireValid(typeof file === 'string' && isAbsolute(file) && text(installation) &&
      [post,authorize,current,now,schedule,cancel].every(fn => typeof fn === 'function'));
    this.#post = post;
    this.#authorize = authorize;
    this.#current = current;
    this.#timers = {now,schedule,cancel};
    this.#installation = installation;
    const fresh = !existsSync(file);
    if (fresh) closeSync(openSync(file, 'wx', 0o600));
    const info = lstatSync(file);
    requireValid(info.isFile() && (process.platform === 'win32' || !(info.mode & 0o077)));
    this.#db = new DatabaseSync(file);
    try {
      this.#db.exec('PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;');
      if (fresh) {
        this.#db.exec(`
          BEGIN IMMEDIATE;
          CREATE TABLE machine (id INTEGER PRIMARY KEY CHECK(id=1), installation TEXT NOT NULL) STRICT;
          CREATE TABLE decisions (
            request_id TEXT PRIMARY KEY, decision_id TEXT NOT NULL UNIQUE,
            proof_hash TEXT NOT NULL, receipt_id TEXT NOT NULL UNIQUE,
            outcome TEXT NOT NULL CHECK(outcome IN ('completed','cancelled')),
            job_id TEXT NOT NULL, grant_id TEXT NOT NULL, generation INTEGER NOT NULL,
            kind TEXT NOT NULL, executor_id TEXT NOT NULL, owner_id TEXT NOT NULL,
            late INTEGER CHECK(late IN (0,1))
          ) STRICT;
          CREATE TABLE product_operations (
            request_id TEXT PRIMARY KEY REFERENCES decisions(request_id) DEFERRABLE INITIALLY DEFERRED,
            project_id TEXT NOT NULL, object_type TEXT NOT NULL, object_id TEXT NOT NULL,
            operation TEXT NOT NULL, params_digest TEXT NOT NULL
          ) STRICT;
        `);
        this.#db.prepare('INSERT INTO machine VALUES (1,?)').run(installation);
        this.#db.exec('COMMIT');
      }
      requireValid(this.#db.prepare('SELECT installation FROM machine WHERE id = 1').get()?.installation === installation);
    } catch (error) {
      this.close();
      throw error;
    }
  }

  receipt(requestId) {
    const row = this.#db.prepare('SELECT * FROM decisions WHERE request_id=?').get(requestId);
    if (!row) return null;
    const {proof_hash, late, ...receipt} = row;
    return {...receipt,reported:late !== null,late:late === null ? null : Boolean(late)};
  }

  effect(requestId) {
    const row = this.#db.prepare('SELECT * FROM product_operations WHERE request_id=?').get(requestId);
    return row ? {...row} : null;
  }

  pending() {
    return this.#db.prepare('SELECT request_id FROM decisions WHERE late IS NULL ORDER BY rowid')
      .all().map(row => row.request_id);
  }

  async retry(requestId) {
    const receipt = this.receipt(requestId);
    requireValid(receipt);
    if (receipt.reported) return receipt;
    if (!this.#reports.has(requestId)) {
      this.#reports.set(requestId, this.#report(receipt).finally(() => this.#reports.delete(requestId)));
    }
    return this.#reports.get(requestId);
  }

  async #report(receipt) {
    const {decision_id, request_id, outcome, receipt_id} = receipt;
    let reply;
    try {
      reply = await this.#post({action:'machine-result',decision_id,request_id,outcome,receipt_id});
    } catch { return receipt; }
    if (!this.#db || reply?.ok !== true || typeof reply.late !== 'boolean') return receipt;
    this.#db.prepare('UPDATE decisions SET late=? WHERE request_id=? AND late IS NULL')
      .run(Number(reply.late), request_id);
    return this.receipt(request_id);
  }

  async execute(proof, {continueProof, portions = 0, prepare} = {}) {
    const reserve = structuredClone(proof);
    const payload = decode(reserve, this.#installation, 'reserve');
    const {request_id} = payload;
    const hash = digest(reserve);
    const saved = this.#db.prepare('SELECT proof_hash FROM decisions WHERE request_id=?').get(request_id);
    if (saved) {
      requireValid(saved.proof_hash === hash);
      return this.receipt(request_id);
    }
    const active = this.#running.get(request_id);
    if (active) {
      requireValid(active.hash === hash);
      return active.promise;
    }
    requireValid(portions === 0 || (positive(portions) && typeof prepare === 'function'));
    const next = structuredClone(continueProof);
    if (portions) {
      requireValid(isDeepStrictEqual(decode(next, this.#installation, 'continue'),
        {...payload,action:'continue'}));
    }
    // Register the in-flight request before calling application callbacks.
    const promise = Promise.resolve().then(() =>
      this.#run(payload, hash, reserve, next, portions, prepare)
    ).finally(() => this.#running.delete(request_id));
    this.#running.set(request_id, {hash,promise});
    return promise;
  }

  async #run(payload, hash, proof, next, portions, prepare) {
    const {now,schedule,cancel} = this.#timers;
    let decision, began, deadline, timer;
    const live = () => {
      const t = now();
      return this.#db && !guard.signal.aborted && t >= began && t < deadline;
    };
    const local = () => permitted(this.#authorize, payload, decision) &&
      permitted(this.#current, payload, decision) && live();
    const guard = new WorkGuard(async signal => {
      const start = now();
      if (!this.#db || (decision && !live())) return false;
      const answer = await this.#post({action:'machine',proof:structuredClone(decision ? next : proof)});
      if (signal.aborted || !this.#db) return false;
      const verified = identity(answer, decision ? {...payload,action:'continue'} : payload);
      if (decision && (!live() || !isDeepStrictEqual(verified, decision))) return false;
      decision = verified;
      if (!positive(answer.ttl_ms) || answer.ttl_ms > 5000) return false;
      began = start;
      deadline = start + answer.ttl_ms;
      if (!live()) return false;
      // Preserve a shorter server lease while the next check is in flight.
      cancel(timer);
      timer = schedule(() => guard.stop(), deadline - now());
      return true;
    }, this.#timers);
    this.#guards.add(guard);
    try {
      let allowed = await guard.next();
      requireValid(decision && this.#db);
      for (let i=0; allowed && i<portions; i++) {
        allowed = local() && await preparePart(prepare, i, guard.signal) &&
          live() && await guard.next();
      }
      requireValid(this.#db);
      this.#commit(payload, hash, decision, () => allowed && live() && local());
    } finally {
      cancel(timer);
      guard.stop();
      this.#guards.delete(guard);
    }
    return this.retry(payload.request_id);
  }

  #commit(payload, hash, decision, mayApply) {
    const {request_id, grant_id, executor_id, project_id, object_type, object_id, operation} = payload;
    const {decision_id, job_id, owner_id, kind, generation} = decision;
    const receiptId = randomUUID();
    const paramsHash = digest(payload.params);
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const completed = mayApply();
      if (completed) {
        // This INSERT is the simulator's only observable business effect.
        this.#db.prepare('INSERT INTO product_operations VALUES (?,?,?,?,?,?)')
          .run(request_id, project_id, object_type, object_id, operation, paramsHash);
      }
      this.#db.prepare('INSERT INTO decisions VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)')
        .run(request_id, decision_id, hash, receiptId, completed ? 'completed' : 'cancelled',
          job_id, grant_id, generation, kind, executor_id, owner_id);
      this.#db.exec('COMMIT');
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  close() {
    for (const guard of this.#guards) guard.stop();
    this.#db?.close();
    this.#db = null;
  }
}
