// Trusted transport supplies the binding. This module never authorizes a
// user, produces a card, or treats a stored reference as a grant.
import {createHash} from 'node:crypto';
import {validateBinding,validateEvent,removed,identifier} from './contract.mjs';

const retention = 30*86400000;
const empty = Object.freeze([]);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const objectKey = e => digest([e.object_type,e.object_id]);
function need(ok,code='invalid_event') { if (!ok) throw Error(code); }
function scopeOf(binding,side) {
  const {studio,installation,project,source} = validateBinding(binding);
  const keys = [studio,installation,project,source];
  return {key:digest([side,...keys]),installation:digest([side,studio,installation]),channel:digest(keys)};
}
function batch(events,binding) {
  need(Array.isArray(events) && events.length > 0 && events.length <= 100,'invalid_batch');
  return events.map(input => {
    need(Buffer.byteLength(JSON.stringify(input)) <= 8192,'event_limit');
    const event = validateEvent(input,binding);
    need(Number.isSafeInteger(event.sequence) && event.sequence > 0
      && Number.isSafeInteger(event.object_version) && event.object_version > 0
      && Number.isFinite(Date.parse(event.occurred_at)));
    return Object.freeze(event);
  });
}
function exact(value,keys) {
  need(value && Object.getPrototypeOf(value) === Object.prototype
    && Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value,k)),'snapshot');
}
function validateSnapshot(s,binding,snapshot) {
  exact(snapshot,['channel','stream','sequence','rows']);
  const {channel,stream,sequence,rows} = snapshot;
  need(channel === s.channel && identifier(stream) && Number.isSafeInteger(sequence) && sequence >= 0
    && Array.isArray(rows) && (sequence === 0 || rows.length > 0),'snapshot');
  const objects = new Map(), positions = new Set(), ids = new Set();
  for (const row of rows) {
    exact(row,['object','version','gone','value']);
    const {object,version,gone,value} = row;
    need(typeof object === 'string' && object.startsWith(channel+'.') &&
      /^[0-9a-f]{64}$/.test(object.slice(65)) && Number.isSafeInteger(version)
      && version > 0 && (gone === 0 || gone === 1),'snapshot');
    const key = object.slice(65);
    need(!objects.has(key),'snapshot');
    let event = null;
    if (value !== null) {
      need(typeof value === 'string' && Buffer.byteLength(value) <= 8192,'snapshot');
      event = validateEvent(JSON.parse(value),binding);
      need(value === JSON.stringify(event) && event.stream_id === stream && event.sequence <= sequence
        && !positions.has(event.sequence) && !ids.has(event.event_id) && objectKey(event) === key
        && event.object_version === version && Number(removed(event)) === gone,'snapshot');
      positions.add(event.sequence);
      ids.add(event.event_id);
    }
    objects.set(key,{event,version,gone});
  }
  return objects;
}

function storage(db,side,{now=Date.now}={}) {
  db.exec(`
    PRAGMA busy_timeout=5000;
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=FULL;
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS activity_stream(
      scope TEXT PRIMARY KEY, stream TEXT NOT NULL, position INTEGER NOT NULL,
      highest INTEGER NOT NULL, blocked INTEGER NOT NULL, revision INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS activity_retired(
      scope TEXT NOT NULL, stream TEXT NOT NULL, PRIMARY KEY(scope,stream)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS activity_receipt(
      installation TEXT NOT NULL, event TEXT NOT NULL, digest TEXT NOT NULL,
      scope TEXT NOT NULL, stream TEXT NOT NULL, position INTEGER NOT NULL,
      PRIMARY KEY(installation,event), UNIQUE(scope,stream,position)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS activity_frontier(
      scope TEXT NOT NULL, object TEXT NOT NULL, version INTEGER NOT NULL,
      gone INTEGER NOT NULL, expires INTEGER NOT NULL, value TEXT,
      PRIMARY KEY(scope,object)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS activity_retention ON activity_frontier(expires)
      WHERE value IS NOT NULL;
    CREATE TABLE IF NOT EXISTS activity_queue(
      installation TEXT NOT NULL, scope TEXT NOT NULL, position INTEGER NOT NULL,
      expires INTEGER NOT NULL, value TEXT NOT NULL, PRIMARY KEY(scope,position)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS activity_installation ON activity_queue(installation);
    CREATE INDEX IF NOT EXISTS activity_deadline ON activity_queue(expires);
    CREATE TABLE IF NOT EXISTS activity_incident(
      scope TEXT NOT NULL, reason TEXT NOT NULL, stamp INTEGER NOT NULL, count INTEGER NOT NULL,
      previous TEXT, incoming TEXT, PRIMARY KEY(scope,reason)
    ) STRICT;
  `);
  const statements = new Map();
  function sql(statement) {
    if (!statements.has(statement)) statements.set(statement,db.prepare(statement));
    return statements.get(statement);
  }
  function transaction(fn,begin='BEGIN IMMEDIATE') {
    db.exec(begin);
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
  }
  const scope = binding => scopeOf(binding,side);
  function head(s,stream=null) {
    return sql('SELECT * FROM activity_stream WHERE scope=?').get(s.key)
      ?? {stream,position:0,highest:0,blocked:0,revision:0};
  }
  function persist(s,h) {
    sql(`INSERT INTO activity_stream VALUES(?,?,?,?,?,1)
      ON CONFLICT(scope) DO UPDATE SET stream=excluded.stream,position=excluded.position,
      highest=excluded.highest,blocked=excluded.blocked,revision=activity_stream.revision+1`)
      .run(s.key,h.stream,h.position,h.highest,h.blocked);
  }
  function report(s,reason,previous=null,incoming=null) {
    sql(`INSERT INTO activity_incident VALUES(?,?,?,1,?,?)
      ON CONFLICT(scope,reason) DO UPDATE SET stamp=excluded.stamp,count=count+1,
      previous=excluded.previous,incoming=excluded.incoming`)
      .run(s.key,reason,now(),previous,incoming);
  }
  function issues(binding) {
    return sql('SELECT reason,stamp,count,previous,incoming FROM activity_incident WHERE scope=? ORDER BY reason')
      .all(scope(binding).key);
  }
  function rotate(s,h,stream) {
    need(!sql('SELECT 1 FROM activity_retired WHERE scope=? AND stream=?').get(s.key,stream),'retired');
    if (h.stream) sql('INSERT INTO activity_retired VALUES(?,?)').run(s.key,h.stream);
    h.stream = stream;
    h.highest = h.position = 0;
    h.blocked = 1;
  }
  function remember(s,e) {
    const value = digest([s.channel,e]), id = digest(e.event_id);
    const result = sql('INSERT OR IGNORE INTO activity_receipt VALUES(?,?,?,?,?,?)')
      .run(s.installation,id,value,s.key,e.stream_id,e.sequence);
    if (result.changes) return 'new';
    const old = sql(`SELECT digest FROM activity_receipt WHERE installation=? AND event=?
      UNION ALL SELECT digest FROM activity_receipt WHERE scope=? AND stream=? AND position=?`)
      .get(s.installation,id,s.key,e.stream_id,e.sequence);
    if (old.digest === value) return 'duplicate';
    report(s,'conflict',old.digest,value);
    return 'conflict';
  }
  // An equal-version removal wins, regardless of arrival order. Only hashes
  // and monotone version fences survive expiry, never a link or rendered text.
  function merge(s,object,version,gone,expires,value) {
    sql(`INSERT INTO activity_frontier VALUES(?,?,?,?,?,?)
      ON CONFLICT(scope,object) DO UPDATE SET version=excluded.version,gone=excluded.gone,
        expires=excluded.expires,value=excluded.value
      WHERE excluded.version>activity_frontier.version
        OR (excluded.version=activity_frontier.version AND
          (excluded.gone>activity_frontier.gone OR (activity_frontier.value IS NULL
            AND excluded.gone=activity_frontier.gone AND activity_frontier.expires>0)))`)
      .run(s.key,object,version,gone,expires,value);
  }
  function project(s,e,at) {
    const expires = Math.min(at,Date.parse(e.occurred_at))+retention;
    const gone = removed(e);
    merge(s,objectKey(e),e.object_version,Number(gone),expires > at ? expires : 0,
      expires > at && (!gone || side === 'source') ? JSON.stringify(e) : null);
  }
  function clean() {
    return transaction(() => {
      const at = now();
      const expired = sql('SELECT DISTINCT scope FROM activity_queue WHERE expires<=?').all(at);
      for (const {scope:key} of expired) {
        sql('UPDATE activity_stream SET blocked=1,revision=revision+1 WHERE scope=?').run(key);
        report({key},'expired');
        sql('DELETE FROM activity_queue WHERE scope=?').run(key);
      }
      const result = sql(`UPDATE activity_frontier SET value=NULL,expires=0
        WHERE expires<=? AND value IS NOT NULL`).run(at);
      return {references:result.changes,queues:expired.length};
    });
  }
  function sweep() {
    const at = now();
    if (sql('SELECT 1 FROM activity_queue WHERE expires<=? LIMIT 1').get(at) ||
        sql('SELECT 1 FROM activity_frontier WHERE value IS NOT NULL AND expires<=? LIMIT 1').get(at)) clean();
  }
  return {now,sql,transaction,scope,head,persist,report,issues,rotate,remember,merge,project,clean,sweep};
}

export function createJournal(db,options) {
  const a = storage(db,'receiver',options);
  const cache = new Map();
  const receipt = (s,h,conflict=false) => ({channel:s.channel,stream:h.stream,
    sequence:h.position,reconcile:Boolean(h.blocked),conflict});

  function accept(binding,events) {
    const s = a.scope(binding), rows = batch(events,binding);
    a.sweep();
    return a.transaction(() => {
      const h = a.head(s,rows[0].stream_id);
      let conflict = false;
      for (const e of rows) {
        if (e.stream_id !== h.stream) {
          if (a.sql('SELECT 1 FROM activity_retired WHERE scope=? AND stream=?').get(s.key,e.stream_id))
            throw Error('retired');
          a.report(s,'generation');
          h.blocked = 1;
          break;
        }
        const result = a.remember(s,e);
        if (result === 'conflict') {
          h.blocked = 1;
          conflict = true;
          break;
        }
        if (e.sequence <= h.position) continue;
        h.highest = Math.max(h.highest,e.sequence);
        if (h.blocked || e.sequence !== h.position+1) {
          if (!h.blocked) a.report(s,'gap');
          h.blocked = 1;
          break;
        }
        a.project(s,e,a.now());
        h.position = e.sequence;
      }
      a.persist(s,h);
      return receipt(s,h,conflict);
    });
  }

  function list(binding) {
    const s = a.scope(binding), h = a.head(s), at = a.now();
    const cached = cache.get(s.key);
    if (cached && cached.until > at && cached.revision === h.revision && !h.blocked)
      return cached.rows;
    cache.delete(s.key);
    a.sweep();
    if (h.blocked || !h.stream) return empty;
    let until = Infinity;
    const entries = a.sql(`SELECT value,expires FROM activity_frontier JOIN activity_stream USING(scope)
      WHERE scope=? AND value IS NOT NULL AND expires>? AND gone=0 AND blocked=0 AND revision=?`)
      .all(s.key,at,h.revision);
    const rows = entries.map(({value,expires}) => {
      until = Math.min(until,expires);
      return Object.freeze(JSON.parse(value));
    });
    rows.sort((a,b) => Date.parse(b.occurred_at)-Date.parse(a.occurred_at)
      || (a.event_id < b.event_id ? -1 : a.event_id > b.event_id ? 1 : 0));
    cache.set(s.key,{revision:h.revision,until,rows:Object.freeze(rows)});
    return rows;
  }

  // Only the authenticated source sync path can submit a complete cut.
  // Missing rows disappear atomically. An unfinished or stale cut cannot
  // advance the confirmed position, reopen a retired stream or lift a gap.
  function apply(binding,snapshot) {
    const s = a.scope(binding);
    const objects = validateSnapshot(s,binding,snapshot);
    const {stream,sequence} = snapshot;
    return a.transaction(() => {
      a.sql('SAVEPOINT verify_snapshot').run();
      const h = a.head(s);
      const changed = stream !== h.stream;
      if (changed) a.rotate(s,h,stream);
      need(sequence >= h.highest,'stale_snapshot');
      const prior = a.sql('SELECT object,version,gone FROM activity_frontier WHERE scope=?').all(s.key);
      for (const old of prior) {
        const row = objects.get(old.object);
        need((!row && changed) || (row && (row.version > old.version ||
          (row.version === old.version && row.gone >= old.gone))),'stale_snapshot');
      }
      for (const {event} of objects.values()) {
        if (event && a.remember(s,event) === 'conflict') {
          // Keep the alert and the fence, never a partial set of receipts
          // or the generation change from the conflicted snapshot.
          a.sql('ROLLBACK TO verify_snapshot').run();
          a.sql('RELEASE verify_snapshot').run();
          const previous = a.head(s,stream);
          a.remember(s,event);
          previous.blocked = 1;
          a.persist(s,previous);
          return receipt(s,previous,true);
        }
      }
      a.sql('RELEASE verify_snapshot').run();
      a.sql('UPDATE activity_frontier SET value=NULL WHERE scope=?').run(s.key);
      const at = a.now();
      for (const [object,row] of objects) {
        if (row.event) a.project(s,row.event,at);
        else a.merge(s,object,row.version,row.gone,0,null);
      }
      a.sql('UPDATE activity_frontier SET expires=0 WHERE scope=? AND value IS NULL').run(s.key);
      h.highest = h.position = sequence;
      h.blocked = 0;
      a.persist(s,h);
      return receipt(s,h);
    });
  }
  return Object.freeze({accept,list,clean:() => { cache.clear(); return a.clean(); },issues:a.issues,apply});
}

export function createOutbox(db,{limit=4096,now=Date.now}={}) {
  need(Number.isSafeInteger(limit) && limit >= 1,'queue_limit');
  const a = storage(db,'source',{now});
  const queueSize = s => a.sql('SELECT count(*) AS n FROM activity_queue WHERE scope=?').get(s.key).n;
  const describe = (s,h) => ({stream:h.stream,sequence:h.position,pending:queueSize(s),reconcile:Boolean(h.blocked)});

  function status(binding) {
    a.sweep();
    const s = a.scope(binding);
    return describe(s,a.head(s));
  }
  function commit(binding,events,mutate=()=>{}) {
    const s = a.scope(binding), rows = batch(events,binding);
    a.sweep();
    return a.transaction(() => {
      const h = a.head(s,rows[0].stream_id), fresh = [];
      for (const e of rows) {
        need(e.stream_id === h.stream,'generation');
        const result = a.remember(s,e);
        need(result !== 'conflict','conflict');
        if (result === 'duplicate') continue;
        need(e.sequence === h.position+1,'gap');
        h.position = h.highest = e.sequence;
        fresh.push(e);
      }
      if (!fresh.length) return describe(s,h);
      need(typeof mutate === 'function' && mutate.constructor.name !== 'AsyncFunction','async_change');
      const result = mutate(db,Object.freeze(fresh));
      need(typeof result?.then !== 'function','async_change');
      const at = now();
      const used = a.sql('SELECT count(*) AS n FROM activity_queue WHERE installation=?').get(s.installation).n;
      const expired = fresh.some(e => Date.parse(e.occurred_at)+retention <= at);
      if (!h.blocked && (used+fresh.length > limit || expired)) {
        // Preserve the projection and the durable need for a snapshot instead
        // of blocking the source mutation, including on an incoming revoke.
        h.blocked = 1;
        a.report(s,expired ? 'expired' : 'overflow');
        a.sql('DELETE FROM activity_queue WHERE scope=?').run(s.key);
      }
      for (const e of fresh) {
        a.project(s,e,at);
        if (!h.blocked) a.sql('INSERT INTO activity_queue VALUES(?,?,?,?,?)')
          .run(s.installation,s.key,e.sequence,Math.min(at,Date.parse(e.occurred_at))+retention,JSON.stringify(e));
      }
      a.persist(s,h);
      return describe(s,h);
    });
  }

  function rotate(binding,stream) {
    need(identifier(stream),'generation');
    const s = a.scope(binding);
    return a.transaction(() => {
      const h = a.head(s);
      need(h.stream && h.stream !== stream,'generation');
      a.rotate(s,h,stream);
      a.sql('DELETE FROM activity_queue WHERE scope=?').run(s.key);
      a.sql('UPDATE activity_frontier SET value=NULL WHERE scope=?').run(s.key);
      a.persist(s,h);
      return describe(s,h);
    });
  }

  function pending(binding) {
    a.sweep();
    const s = a.scope(binding);
    return a.sql('SELECT value FROM activity_queue WHERE scope=? ORDER BY position LIMIT 100')
      .all(s.key).map(row => JSON.parse(row.value));
  }
  function confirm(binding,receipt,snapshot) {
    const s = a.scope(binding);
    return a.transaction(() => {
      const h = a.head(s);
      need(h.stream && receipt.channel === s.channel && receipt.stream === h.stream &&
        Number.isSafeInteger(receipt.sequence) && receipt.sequence >= 0 && receipt.sequence <= h.position
        && typeof receipt.reconcile === 'boolean' && typeof receipt.conflict === 'boolean','receipt');
      if (receipt.reconcile || receipt.conflict) {
        h.blocked = 1;
        a.report(s,receipt.conflict ? 'conflict' : 'gap');
        a.persist(s,h);
      } else {
        a.sql('DELETE FROM activity_queue WHERE scope=? AND position<=?').run(s.key,receipt.sequence);
        if (snapshot && receipt.sequence === h.position) {
          h.blocked = 0;
          a.persist(s,h);
        }
      }
      return describe(s,h);
    });
  }
  const ack = (binding,receipt) => confirm(binding,receipt,false);
  function snapshot(binding) {
    a.sweep();
    const s = a.scope(binding);
    // Materialize the cut before delivering it. New commits during delivery
    // are not included in its acknowledgement and remain queued or flagged.
    return a.transaction(() => {
      const h = a.head(s);
      need(h.stream,'generation');
      const rows = a.sql('SELECT object,version,gone,value FROM activity_frontier WHERE scope=?').all(s.key);
      return {channel:s.channel,stream:h.stream,sequence:h.position,
        rows:rows.map(row => ({...row,object:s.channel+'.'+row.object}))};
    },'BEGIN');
  }
  const confirmSnapshot = (binding,receipt) => confirm(binding,receipt,true);
  function sync(binding,journal) {
    return confirmSnapshot(binding,journal.apply(binding,snapshot(binding)));
  }
  function flush(binding,journal) {
    const state = status(binding);
    if (state.reconcile) return sync(binding,journal);
    const rows = pending(binding);
    return rows.length ? ack(binding,journal.accept(binding,rows)) : state;
  }
  return Object.freeze({commit,status,pending,ack,flush,sync,rotate,snapshot,confirmSnapshot,
    clean:a.clean,issues:a.issues});
}
