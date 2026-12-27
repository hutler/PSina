// Trusted service layer. Only the authenticated HTTP handlers may choose an owner
// and project. Object names and client-supplied IDs are never filesystem paths.
import {createHash,randomUUID} from 'node:crypto';
import {lstat,open,readFile,realpath,unlink} from 'node:fs/promises';
import {dirname,isAbsolute,join,relative,resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';

const MiB = 1024*1024;
const defaults = {version:1,maxBytes:25*MiB,ownerBytes:250*MiB,projectBytes:2048*MiB,
  retentionMs:30*86400000,uploadMs:3600000};
const uuid = value => typeof value === 'string'
  && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
export const sha256 = value => createHash('sha256').update(value).digest('hex');
const goodName = name => typeof name === 'string' && name.trim() && name.length <= 255
  && name.isWellFormed() && !/[\p{Cc}\p{Cf}\\/]/u.test(name) && !['.','..'].includes(name);
const goodActor = value => typeof value === 'string' && value.length > 0 && value.length <= 256
  && value.isWellFormed() && !/[\p{Cc}\p{Cf}]/u.test(value);

function fail(code) { throw Object.assign(new Error(code),{code}); }
export function storagePolicy(overrides = {}) {
  const p = {...defaults,...overrides};
  if (Object.entries(p).some(([k,v]) => !Object.hasOwn(defaults,k) || !Number.isSafeInteger(v) || v < 1)
      || p.version > 2147483647 || p.maxBytes > defaults.maxBytes
      || p.uploadMs > 86400000 || p.retentionMs > defaults.retentionMs) fail('invalid_request');
  return Object.freeze(p);
}

export async function paths(root,epochFile) {
  const web = fileURLToPath(new URL('./public/',import.meta.url));
  const inside = (parent,child) => {
    const rel = relative(parent,child);
    return !isAbsolute(rel) && rel !== '..' && !rel.startsWith('..'+sep);
  };
  if (!isAbsolute(root) || !isAbsolute(epochFile) || resolve(root) !== root
      || await realpath(root) !== root || await realpath(dirname(epochFile)) !== dirname(epochFile)
      || inside(root,epochFile) || inside(web,root) || inside(web,epochFile)) fail('unavailable');
  for (const dir of [root,dirname(epochFile)]) {
    const info = await lstat(dir);
    if (!info.isDirectory() || (process.platform !== 'win32' && (info.mode & 0o077))) fail('unavailable');
  }
}

export async function witness(epochFile) {
  try {
    const info = await lstat(epochFile);
    if (!info.isFile() || info.nlink !== 1 || info.size > 1024) fail('unavailable');
    const data = JSON.parse(await readFile(epochFile,'utf8'));
    if (!uuid(data.installation) || !Number.isSafeInteger(data.epoch) || data.epoch < 1
        || typeof data.verified !== 'boolean') fail('unavailable');
    return data;
  } catch { fail('unavailable'); }
}

export async function blobPath(root,epoch,key) {
  if (!uuid(key) || !Number.isSafeInteger(epoch) || epoch < 1) fail('integrity');
  const dir = join(root,String(epoch));
  if (!(await lstat(dir)).isDirectory()) fail('integrity');
  return join(dir,key);
}

export async function checkedBytes(root,epoch,row) {
  try {
    const file = await blobPath(root,epoch,row.storage_key);
    const info = await lstat(file);
    if (!info.isFile() || info.nlink !== 1 || info.size !== Number(row.size)) fail('integrity');
    const data = await readFile(file);
    if (data.length !== Number(row.size) || sha256(data) !== row.sha256) fail('integrity');
    return data;
  } catch { fail('integrity'); }
}

function version(row) {
  if (!row) return null;
  const {id,file_id,owner,project,name,media_type,status,sha256,receipt,policy_version} = row;
  return {id,file_id,owner,project,name,media_type,status,sha256,receipt,policy_version,
    size:Number(row.size),created_at:Number(row.created_at),expires_at:Number(row.expires_at),
    deleted_at:row.deleted_at === null ? null : Number(row.deleted_at)};
}

// One bounded reservation, one pass over the body. A replay computes the same
// digest without allocating a second file or reserving the bytes twice.
async function receive(stream,size,handle,timeout,valid=()=>true) {
  const hash = createHash('sha256');
  let received = 0, complete = false;
  const iterator = stream[Symbol.asyncIterator]();
  const until = performance.now()+timeout;
  // A fresh timer per read avoids retaining a reaction per tiny input chunk
  // on one pending timeout promise for the entire upload.
  async function next() {
    const remaining = until-performance.now();
    if (remaining <= 0) fail('unavailable');
    let timer;
    try {
      const expired = new Promise((_,reject) => {
        timer = setTimeout(() => reject(Object.assign(new Error('unavailable'),{code:'unavailable'})),remaining);
      });
      return await Promise.race([iterator.next(),expired]);
    } finally { clearTimeout(timer); }
  }
  try {
    for (;;) {
      const {value,done} = await next();
      if (!valid()) fail('unavailable');
      if (done) break;
      if (!(value instanceof Uint8Array)) fail('invalid_request');
      received += value.byteLength;
      if (received > size) fail('too_large');
      hash.update(value);
      if (handle) await handle.writeFile(value);
    }
    if (received !== size) fail('invalid_request');
    if (handle) await handle.sync();
    complete = true;
    return hash.digest('hex');
  } finally {
    if (!complete) {
      stream.destroy?.();
      Promise.resolve(iterator.return?.()).catch(() => {});
    }
  }
}

export async function openStore({pool,root,epochFile,scan,now=Date.now,policy:overrides}) {
  await paths(root,epochFile);
  const policy = storagePolicy(overrides);
  const initial = await witness(epochFile);

  // The shared lock serializes service transactions with operator maintenance.
  // Never reuse a process across a restore, even after verification succeeds.
  async function gate(control) {
    const current = await witness(epochFile);
    if (!control?.verified || !current.verified || !initial.verified
        || control.installation !== current.installation || Number(control.epoch) !== current.epoch
        || current.installation !== initial.installation || current.epoch !== initial.epoch) fail('unavailable');
  }
  async function tx(fn) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const control = (await client.query('SELECT * FROM files.lock_control()')).rows[0];
      await gate(control);
      const result = await fn(client,initial.epoch,now());
      await gate(control);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally { client.release(); }
  }
  const epoch = () => tx((_,value) => value);
  await epoch();

  const event = (c,row,action,reason=null) => c.query(`
    INSERT INTO files.events(action,actor,version_id,happened_at,policy_version,reason)
    VALUES($1,$2,$3,$4,$5,$6)`,[action,row.owner,row.id,now(),policy.version,reason]);

  async function locked(c,id,owner) {
    if (!uuid(id)) fail('denied');
    const row = (await c.query('SELECT * FROM files.versions WHERE id=$1 FOR UPDATE',[id])).rows[0];
    if (!row || (owner !== undefined && owner !== row.owner)) fail('denied');
    return row;
  }
  const live = row => row.status !== 'deleted' && Number(row.expires_at) > now();
  async function get(id) {
    if (!uuid(id)) return null;
    return tx(async c => {
      const row = (await c.query('SELECT * FROM files.versions WHERE id=$1',[id])).rows[0];
      return row && live(row) ? version(row) : null;
    });
  }
  async function rename(id,owner,name) {
    if (!goodName(name) || !goodActor(owner)) fail('invalid_request');
    return tx(async c => {
      const row = await locked(c,id,owner);
      if (!live(row)) fail('denied');
      await c.query('UPDATE files.versions SET name=$2 WHERE id=$1',[id,name]);
      await event(c,row,'rename');
      return version({...row,name});
    });
  }
  async function mark(c,row,reason) {
    if (row.status === 'deleted') return row;
    const updated = (await c.query(`
      UPDATE files.versions SET status='deleted',deleted_at=$2,receipt=gen_random_uuid()
      WHERE id=$1 RETURNING *`,[row.id,now()])).rows[0];
    await event(c,row,'delete',reason);
    return updated;
  }
  async function remove(id,owner) {
    if (!goodActor(owner)) fail('denied');
    return tx(async c => version(await mark(c,await locked(c,id,owner),'owner')));
  }
  async function purge(id) {
    return tx(async (c,e) => {
      const row = await locked(c,id);
      if (row.status !== 'deleted' || row.purged_at !== null) return 0;
      const path = await blobPath(root,e,row.storage_key);
      try { await unlink(path); } catch (error) { if (error.code !== 'ENOENT') throw error; }
      await c.query('UPDATE files.versions SET purged_at=$2 WHERE id=$1',[id,now()]);
      await event(c,row,'purge');
      return Number(row.size);
    });
  }
  async function clean() {
    const ids = await tx(async (c,_,at) => (await c.query(`
      SELECT id FROM files.versions WHERE purged_at IS NULL AND (status IN ('deleted','rejected')
        OR expires_at <= $1 OR (status='receiving' AND upload_until <= $1))`,[at])).rows);
    let bytes = 0, purged = 0, failures = 0;
    for (const {id} of ids) {
      try {
        await tx(async c => {
          const row = await locked(c,id);
          if (!live(row)) await mark(c,row,'expired');
          else if (row.status === 'rejected') await mark(c,row,'rejected');
          else if (row.status === 'receiving' && Number(row.upload_until) <= now())
            await mark(c,row,'interrupted');
        });
        const count = await purge(id);
        if (count) purged++;
        bytes += count;
      } catch { failures++; }
    }
    if (failures) fail('unavailable');
    return {purged,bytes};
  }

  async function retry(id) {
    return tx(async (c,e) => {
      const row = await locked(c,id);
      if (!live(row)) fail('denied');
      if (row.status !== 'quarantine') return version(row);
      const data = await checkedBytes(root,e,row);
      let result;
      try { result = await scan(data,row.media_type); } catch { result = null; }
      if (!['ready','rejected'].includes(result)) {
        await event(c,row,'scan','unavailable');
        return version(row);
      }
      // Never publish different bytes than those submitted for inspection.
      if (sha256(data) !== row.sha256) fail('integrity');
      await checkedBytes(root,e,row);
      if (!live(row)) fail('denied');
      await c.query('UPDATE files.versions SET status=$2 WHERE id=$1',[id,result]);
      await event(c,row,'scan',result);
      return version({...row,status:result});
    });
  }

  async function upload({project,owner,name,mediaType,size,stream,fileId=null,idempotencyKey,authorize}) {
    if (!goodActor(owner) || !goodActor(project) || !goodName(name) || !uuid(idempotencyKey)
        || (fileId !== null && !uuid(fileId)) || !stream?.[Symbol.asyncIterator]
        || !['application/pdf','image/png','image/jpeg'].includes(mediaType)
        || !Number.isSafeInteger(size) || size < 1) fail('invalid_request');
    if (size > policy.maxBytes) fail('too_large');
    const check = async () => { if (authorize && await authorize() !== true) fail('denied'); };
    await check();
    const request = sha256(JSON.stringify([project,owner,name,mediaType,size,fileId]));
    const {row,replay} = await tx(async (c,_,at) => {
      // Only the short reserve transaction holds these locks. The transaction
      // ends before network input, scanning, or subsequent authorization.
      await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1,19))',[owner+':'+idempotencyKey]);
      const prev = (await c.query('SELECT * FROM files.versions WHERE owner=$1 AND idempotency_key=$2',
        [owner,idempotencyKey])).rows[0];
      if (prev) {
        if (prev.request_hash !== request || !prev.sha256 || !live(prev)) fail('conflict');
        return {row:prev,replay:true};
      }
      await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1,20))',[project]);
      const usage = (await c.query(`
        SELECT coalesce(sum(size),0) AS total, coalesce(sum(size) FILTER (WHERE owner=$2),0) AS own
        FROM files.versions WHERE project=$1 AND purged_at IS NULL`,[project,owner])).rows[0];
      if (Number(usage.total) + size > policy.projectBytes
          || Number(usage.own) + size > policy.ownerBytes) fail('quota');
      const file = fileId ?? randomUUID();
      if (fileId !== null) {
        if (!(await c.query('SELECT FROM files.objects WHERE file_id=$1 AND project=$2 AND owner=$3',
          [file,project,owner])).rowCount) fail('denied');
      } else {
        await c.query('INSERT INTO files.objects(file_id,project,owner) VALUES($1,$2,$3)',[file,project,owner]);
      }
      const created = (await c.query(`
        INSERT INTO files.versions(file_id,project,owner,idempotency_key,request_hash,name,media_type,
          size,policy_version,created_at,upload_until,expires_at)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      [file,project,owner,idempotencyKey,request,name,mediaType,size,policy.version,
        at,at+policy.uploadMs,at+policy.retentionMs])).rows[0];
      await event(c,created,'reserve');
      return {row:created,replay:false};
    });
    if (replay) {
      if (await receive(stream,size,null,policy.uploadMs) !== row.sha256) fail('conflict');
      await check();
      const saved = await get(row.id);
      if (!saved) fail('conflict');
      return saved;
    }
    const accepting = current => current.status === 'receiving' && live(current)
      && Number(current.upload_until) > now();
    let handle;
    try {
      await tx(async (c,e) => {
        if (!accepting(await locked(c,row.id))) fail('denied');
        handle = await open(await blobPath(root,e,row.storage_key),'wx',0o600);
      });
      const digest = await receive(stream,size,handle,Math.max(1,Number(row.upload_until)-now()),
        () => accepting(row));
      await handle.close();
      handle = null;
      await check();
      await tx(async c => {
        if (!accepting(await locked(c,row.id))) fail('denied');
        await c.query("UPDATE files.versions SET status='quarantine',sha256=$2 WHERE id=$1",[row.id,digest]);
        await event(c,row,'quarantine');
      });
    } catch (error) {
      await handle?.close().catch(() => {});
      await tx(async c => {
        const current = await locked(c,row.id);
        if (current.status === 'receiving') await mark(c,current,'interrupted');
      });
      await purge(row.id);
      if (['invalid_request','too_large','denied','unavailable'].includes(error.code)) throw error;
      fail('unavailable');
    }
    return retry(row.id);
  }

  async function read(id,offset,length) {
    if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length)
        || length < 1 || length > MiB) fail('invalid_request');
    return tx(async (c,e) => {
      const row = await locked(c,id);
      if (!live(row) || row.status !== 'ready' || offset+length > Number(row.size)) fail('denied');
      const data = await checkedBytes(root,e,row);
      if (!live(row)) fail('denied');
      return Buffer.from(data.subarray(offset,offset+length));
    });
  }
  return Object.freeze({tx,epoch,get,upload,retry,rename,read,remove,clean,policy});
}
