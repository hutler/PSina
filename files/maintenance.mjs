// Trusted operator process. Do not copy the restore fence with the database.
import {createCipheriv,createDecipheriv,randomBytes,randomUUID} from 'node:crypto';
import {mkdir,readdir,rmdir,realpath,unlink} from 'node:fs/promises';
import {dirname,isAbsolute,join,relative,resolve,sep} from 'node:path';
import {pathToFileURL} from 'node:url';
import {Client,Pool} from 'pg';
import {bytes,privatePath,Refusal,requireState as need,save} from '../scripts/operations/operator.mjs';
import {blobPath,checkedBytes,openStore,paths,sha256,storagePolicy,witness} from './store.mjs';

const tables = ['objects','versions','events','shares','share_events'];
const journals = ['withdrawals','deletions'];
const format = 'files-v1';
const maxCatalog = 128*1024*1024;
const outside = (base,path) => {
  const part = relative(base,path);
  return isAbsolute(part) || part === '..' || part.startsWith('..'+sep);
};

// Keep maintenance exclusive even across creation of a fresh target DB.
// The service only needs read access to the separately protected witness.
async function exclusive({admin,root,epochFile},fn) {
  await paths(root,epochFile);
  privatePath(root);
  privatePath(dirname(epochFile));
  const lock = epochFile+'.lock';
  await mkdir(lock,{mode:0o700});
  try {
    await admin.query('BEGIN');
    try {
      await admin.query("SET LOCAL lock_timeout='30s'; SET LOCAL search_path=pg_catalog");
      const control = (await admin.query('SELECT * FROM files.control FOR UPDATE')).rows[0];
      const result = await fn(control);
      await admin.query('COMMIT');
      return result;
    } catch (error) {
      await admin.query('ROLLBACK');
      throw error;
    }
  } finally { await rmdir(lock); }
}

export async function initialize(c) {
  return exclusive(c,async control => {
    need(!control && !(await readdir(c.root)).length
      && !(await c.admin.query('SELECT FROM files.versions LIMIT 1')).rowCount,'not_empty');
    const installation = randomUUID();
    await c.admin.query('INSERT INTO files.control(installation,epoch,verified) VALUES($1,1,true)',[installation]);
    await mkdir(join(c.root,'1'),{mode:0o700});
    save(c.epochFile,JSON.stringify({installation,epoch:1,verified:true}));
    return {epoch:1,verified:true};
  });
}

async function archiveKey({archive,keyFile,epochFile,root}) {
  need(isAbsolute(archive) && await realpath(archive) === archive && outside(root,archive)
    && [root,keyFile,epochFile].every(p => outside(archive,p))
    && outside(root,keyFile) && keyFile !== epochFile,'storage_separation');
  privatePath(archive);
  privatePath(keyFile);
  const key = bytes(keyFile,32);
  need(key.length === 32,'invalid_key');
  return key;
}

function seal(key,label,data) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm',key,nonce,{authTagLength:16});
  cipher.setAAD(Buffer.from(format+'/'+label));
  const ciphertext = Buffer.concat([cipher.update(data),cipher.final()]);
  return Buffer.concat([nonce,cipher.getAuthTag(),ciphertext]);
}
function unseal(key,label,data) {
  try {
    const cipher = createDecipheriv('aes-256-gcm',key,data.subarray(0,12),{authTagLength:16});
    cipher.setAAD(Buffer.from(format+'/'+label));
    cipher.setAuthTag(data.subarray(12,28));
    return Buffer.concat([cipher.update(data.subarray(28)),cipher.final()]);
  } catch { throw new Refusal('authentication_failed'); }
}

export async function backup(c) {
  const key = await archiveKey(c);
  need(!(await readdir(c.archive)).length,'archive_not_empty');
  return exclusive(c,async control => {
    const {installation,epoch,verified} = await witness(c.epochFile);
    need(verified && control?.verified && control.installation === installation
      && Number(control.epoch) === epoch,'unverified');
    const data = {};
    for (const table of [...tables,...journals])
      data[table] = (await c.admin.query('SELECT * FROM files.'+table)).rows;
    const id = randomUUID();
    const live = data.versions.filter(row => row.purged_at === null);
    need(live.every(row => row.status !== 'receiving' && row.status !== 'deleted'),'pending_writes');
    const catalog = Buffer.from(JSON.stringify({format,installation,epoch,id,data}));
    need(catalog.length <= maxCatalog,'catalog_limit');
    for (const row of live) {
      const body = await checkedBytes(c.root,epoch,row);
      save(join(c.archive,row.storage_key),seal(key,id+'/'+row.storage_key,body));
    }
    // A partially written directory is never a complete backup.
    save(join(c.archive,'catalog'),seal(key,'catalog',catalog));
    return {epoch,objects:live.length,digest:sha256(catalog)};
  });
}

// The witness is advanced before any destructive DB change. An interrupted
// restore stays fenced. Retrying consumes another epoch and another directory.
export async function restore(c) {
  const key = await archiveKey(c);
  const restoreData = unseal(key,'catalog',bytes(join(c.archive,'catalog'),maxCatalog+28));
  const {format:version,installation,epoch:source,id,data} = JSON.parse(restoreData);
  const {admin} = c;
  return exclusive(c,async control => {
    const current = await witness(c.epochFile);
    need(version === format && installation === current.installation && source <= current.epoch
      && (!control || (control.installation === installation && Number(control.epoch) <= current.epoch)),
      'wrong_installation');
    const epoch = current.epoch+1;
    need(Number.isSafeInteger(epoch),'epoch_limit');
    save(c.epochFile,JSON.stringify({installation,epoch,verified:false}),true);
    await mkdir(join(c.root,String(epoch)),{mode:0o700});
    await admin.query(`
      INSERT INTO files.control(installation,epoch,verified) VALUES($1,$2,false)
      ON CONFLICT(singleton) DO UPDATE SET epoch=$2,verified=false`,[installation,epoch]);
    // Only the catalog tables are replaced. Preserve post-backup withdrawals
    // and deletion receipts even when they are absent from this snapshot.
    if (control) await admin.query(`
      INSERT INTO files.retired(epoch,storage_key) SELECT $1,storage_key
      FROM files.versions WHERE purged_at IS NULL ON CONFLICT DO NOTHING`,[control.epoch]);
    await admin.query('TRUNCATE '+tables.map(table => 'files.'+table).join(','));
    for (const table of [...tables,...journals]) {
      const target = 'files.'+table;
      const merge = journals.includes(table) ? ' ON CONFLICT DO NOTHING' : '';
      await admin.query('INSERT INTO '+target+' SELECT * FROM jsonb_populate_recordset(NULL::'
        +target+',$1::jsonb)'+merge,[JSON.stringify(data[table])]);
    }
    let count = 0;
    for (const row of data.versions) {
      if (row.purged_at !== null) continue;
      const path = await blobPath(c.root,epoch,row.storage_key);
      const body = unseal(key,id+'/'+row.storage_key,bytes(join(c.archive,row.storage_key),Number(row.size)+28));
      need(body.length === Number(row.size) && sha256(body) === row.sha256,'corrupt_object');
      save(path,body);
      count++;
    }
    return {epoch,verified:false,objects:count,digest:sha256(restoreData)};
  });
}

export async function reconcile(c) {
  const {admin} = c;
  const policy = storagePolicy(c.policy);
  return exclusive(c,async control => {
    const external = await witness(c.epochFile);
    const {installation,epoch} = external;
    need(control && !control.verified && installation === control.installation
      && epoch === Number(control.epoch),'not_restored');
    const versions = (await admin.query('SELECT * FROM files.versions WHERE purged_at IS NULL')).rows;
    need((await readdir(join(c.root,String(epoch)))).length === versions.length,'unexpected_objects');
    let total = 0;
    for (const row of versions) {
      need(['ready','quarantine','rejected'].includes(row.status) && Number(row.size) <= policy.maxBytes,
        'unsafe_state');
      await checkedBytes(c.root,epoch,row);
      total += Number(row.size);
    }
    const excess = await admin.query(`
      SELECT project,owner FROM files.versions WHERE purged_at IS NULL
      GROUP BY GROUPING SETS ((project,owner),(project))
      HAVING sum(size)>CASE WHEN grouping(owner)=0 THEN $1::bigint ELSE $2::bigint END`,
    [policy.ownerBytes,policy.projectBytes]);
    need(!excess.rowCount,'quota');
    const bad = await admin.query(`
      SELECT FROM files.shares s JOIN files.versions v ON s.version_id=v.id
      WHERE s.epoch >= $1 OR s.owner <> v.owner OR s.project <> v.project OR s.expires_at > v.expires_at
        OR s.generation !~ '^[0-9a-f]{64}$' OR (s.revoked_at IS NULL AND v.status <> 'ready')`,[epoch]);
    need(!bad.rowCount,'unsafe_generation');
    const at = (c.now ?? Date.now)();
    const revoked = await admin.query(`
      UPDATE files.shares SET revoked_at=$1 WHERE epoch <> $2 AND revoked_at IS NULL`,[at,epoch]);
    await admin.query(`
      UPDATE files.versions v SET status='deleted',deleted_at=d.deleted_at,receipt=d.receipt
      FROM files.deletions d WHERE d.version_id=v.id AND v.status <> 'deleted'`);
    need(!(await admin.query(`SELECT FROM files.shares s WHERE revoked_at IS NULL OR NOT EXISTS
      (SELECT FROM files.withdrawals w WHERE w.share_id=s.id)`)).rowCount,'withdrawal_missing');
    // The operator supplied a replacement backup, not permission to recursively
    // remove a directory. Only retire names in the previous trusted inventory.
    const retired = await admin.query('SELECT * FROM files.retired WHERE epoch < $1',[epoch]);
    for (const row of retired.rows) {
      try { await unlink(await blobPath(c.root,Number(row.epoch),row.storage_key)); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    await admin.query('DELETE FROM files.retired WHERE epoch < $1',[epoch]);
    await admin.query(`INSERT INTO files.events(action,actor,happened_at,policy_version)
      VALUES('reconcile','maintenance',$1,$2)`,[at,policy.version]);
    await admin.query('UPDATE files.control SET verified=true');
    // Rows remain locked until COMMIT. A failed commit leaves verified=false
    // in the DB, so setting the witness first cannot expose a partial result.
    save(c.epochFile,JSON.stringify({installation,epoch,verified:true}),true);
    return {epoch,verified:true,objects:versions.length,bytes:total,revoked:revoked.rowCount};
  });
}

async function command() {
  const [action,file,...extra] = process.argv.slice(2);
  const commands = {init:initialize,backup,restore,reconcile};
  const clean = action === 'clean';
  need(!extra.length && file && (clean || Object.hasOwn(commands,action)),'usage');
  privatePath(file);
  const profile = JSON.parse(bytes(file));
  privatePath(profile.passwordFile);
  need(Number.isInteger(profile.port) && profile.port > 0 && profile.port <= 65535
    && /^[a-z][a-z0-9_]{0,62}$/.test(profile.database),'configuration');
  const db = {host:'127.0.0.1',port:profile.port,database:profile.database,
    user:clean ? 'files_app' : 'files_owner',password:bytes(profile.passwordFile).toString().trimEnd(),
    ssl:false,connectionTimeoutMillis:10000};
  if (clean) {
    const pool = new Pool(db);
    try {
      const store = await openStore({...profile,pool});
      return await store.clean();
    } finally { await pool.end(); }
  }
  const admin = new Client(db);
  await admin.connect();
  try { return await commands[action]({...profile,admin}); }
  finally { await admin.end(); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { console.log(JSON.stringify(await command())); }
  catch (error) {
    console.error(JSON.stringify({error:error instanceof Refusal ? error.message : 'operation_failed'}));
    process.exitCode = 1;
  }
}
