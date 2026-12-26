import { DatabaseSync } from 'node:sqlite';
import { closeSync, existsSync, lstatSync, openSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { createHash } from 'node:crypto';

export function requireValid(condition) {
  if (!condition) throw new Error('Invalid adapter state or response');
}

export function text(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 512 && !/[\x00-\x1f]/.test(value);
}

export function strings(list) {
  return Array.isArray(list) && list.every(text) && new Set(list).size === list.length;
}

// Hash the complete event, independently of JSON object key order. Tokens
// are generated with 256 random bits and never written in the clear.
export function digest(data) {
  const json = JSON.stringify(data, (_key, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]]))
      : value);
  return createHash('sha256').update(json).digest('hex');
}

// One product process owns this local file. Keep the product snapshot and
// the provider's idempotent acknowledgement in the same commit.
export class Store {
  #db;
  constructor({file, installation, users, exceptions = [], authorship = []}) {
    requireValid(typeof file === 'string' && isAbsolute(file) && text(installation));
    this.fresh = !existsSync(file);
    if (this.fresh) {
      requireValid(strings(users) && strings(exceptions) && strings(authorship));
      closeSync(openSync(file, 'wx', 0o600));
    }
    const info = lstatSync(file);
    requireValid(info.isFile() && (process.platform === 'win32' || !(info.mode & 0o077)));
    this.#db = new DatabaseSync(file);
    try {
      this.#db.exec('PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;');
      if (this.fresh) {
        this.#db.exec(`
          BEGIN IMMEDIATE;
          CREATE TABLE product (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL) STRICT;
          CREATE TABLE receipts (event_id TEXT PRIMARY KEY, sequence INTEGER UNIQUE NOT NULL,
            digest TEXT NOT NULL, acknowledgement TEXT NOT NULL) STRICT;
          CREATE TABLE recovery_checks (at_ms INTEGER NOT NULL, verified INTEGER NOT NULL) STRICT;
        `);
        this.#db.prepare('INSERT INTO product VALUES (1,?)').run(JSON.stringify({
          format:1, installation, users, exceptions, authorship, sessions:[], keys:[],
          sequence:0, generation:0, mode:'standalone', pilot:[], assignments:[],
          inventory_id:null, inventory:null, pendingAck:null, reconcile:false
        }));
        this.#db.exec('COMMIT');
      }
      const state = this.read();
      requireValid(state.format === 1 && state.installation === installation && strings(state.users));
    } catch (error) {
      this.close();
      throw error;
    }
  }

  read() {
    return JSON.parse(this.#db.prepare('SELECT body FROM product WHERE id=1').get().body);
  }

  receipt(eventId) {
    const row = this.#db.prepare('SELECT digest, acknowledgement FROM receipts WHERE event_id=?').get(eventId);
    return row && {digest:row.digest, ack:JSON.parse(row.acknowledgement)};
  }

  change(mutate) {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const current = this.read();
      const result = mutate(current);
      requireValid(!(result instanceof Promise));
      this.#db.prepare('UPDATE product SET body=? WHERE id=1').run(JSON.stringify(current));
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  remember(hash, ack) {
    this.#db.prepare('INSERT INTO receipts VALUES (?,?,?,?)')
      .run(ack.event_id, ack.sequence, hash, JSON.stringify(ack));
  }

  recovery(at, ok) {
    this.#db.prepare('INSERT INTO recovery_checks VALUES (?,?)').run(at, Number(ok));
  }

  close() {
    this.#db.close();
  }
}
