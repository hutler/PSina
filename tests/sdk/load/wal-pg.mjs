// Only for the disposable cluster in scripts/lab-pg.mjs. PG 18 cumulative
// statistics can lag the workload: use the first row as the baseline, not
// zero, and do not infer the timestamp of an individual commit from a delta.
// https://www.postgresql.org/docs/18/monitoring-stats.html
import {basename,join,resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {check,Failure} from '../../../scripts/load/common.mjs';

const sampleMs=250;
const timing=`current_setting('track_io_timing')::boolean AND
    current_setting('track_wal_io_timing')::boolean`;
const monitoring=`(${timing} AND current_setting('log_checkpoints')::boolean AND
    current_setting('log_line_prefix')='%n ')`;

const configuration=`SELECT current_setting('server_version_num')::int AS "serverVersionNum",
  current_setting('fsync')::boolean AS fsync,
  current_setting('synchronous_commit') AS "synchronousCommit",
  current_setting('full_page_writes')::boolean AS "fullPageWrites",
  current_setting('wal_level') AS "walLevel",
  current_setting('wal_sync_method') AS "walSyncMethod",
  current_setting('track_io_timing')::boolean AS "trackIoTiming",
  current_setting('track_wal_io_timing')::boolean AS "trackWalIoTiming",
  current_setting('log_checkpoints')::boolean AS "logCheckpoints",
  current_setting('log_line_prefix')='%n ' AS "logEpochPrefix",
  (SELECT setting::int FROM pg_settings WHERE name='checkpoint_timeout' AND unit='s') AS "checkpointTimeoutSec",
  current_setting('checkpoint_completion_target')::float8 AS "checkpointCompletionTarget",
  pg_size_bytes(current_setting('max_wal_size'))::float8 / 1048576 AS "maxWalSizeMiB"`;

// Aggregate across backend types, including client backends. Do not select
// query text, database names, network addresses, PIDs or log contents.
const counters=`SELECT ${monitoring} AS enabled,
    d.deadlocks::float8 AS deadlocks, d.stats_reset::text AS "databaseReset",
    io.*, w.wal_records::float8 AS "walRecords", w.wal_bytes::float8 AS "walBytes",
    w.wal_fpi::float8 AS "walFullPageImages", w.wal_buffers_full::float8 AS "walBuffersFull",
    c.num_done::float8 AS checkpoints, c.num_timed::float8 AS "checkpointTimed",
    c.num_requested::float8 AS "checkpointRequested",
    c.write_time AS "checkpointWriteMs", c.sync_time AS "checkpointSyncMs",
    c.buffers_written::float8 AS "checkpointBuffers",
    p.wait_event_type AS "checkpointerWaitType", p.wait_event AS "checkpointerWait"
  FROM (SELECT sum(writes)::float8 AS "walWrites",sum(write_time) AS "walWriteMs",
      sum(fsyncs)::float8 AS "walSyncs",sum(fsync_time) AS "walSyncMs"
    FROM pg_stat_io WHERE object='wal') io
  CROSS JOIN pg_stat_wal w CROSS JOIN pg_stat_checkpointer c
  CROSS JOIN (SELECT wait_event_type,wait_event FROM pg_stat_activity
    WHERE backend_type='checkpointer') p
  CROSS JOIN pg_stat_database d WHERE d.datname=current_database()`;

async function one(client,sql){
  const {rows}=await client.query(sql);
  check(rows.length===1,'wal_visibility');
  return rows[0];
}

async function visible(db,observer){
  // SIGHUP is asynchronous. Verify on the already running application,
  // migrator and lab sessions, not just on a newly opened admin connection.
  const deadline=performance.now()+10000;
  for(;;){
    const flags=await Promise.all([db.app,db.migrator,db.admin,observer].map(client=>
      one(client,'SELECT '+(client===observer?monitoring:timing)+' AS ok')));
    if(flags.every(row=>row.ok===true))return;
    check(performance.now()<deadline,'wal_reload_visibility');
    await delay(25);
  }
}

async function configure(db,observer){
  const target=await one(observer,`SELECT current_setting('data_directory') AS root,
    current_user='psina_lab' AND current_database()='postgres' AND
    inet_server_addr()='127.0.0.1'::inet AND NOT pg_is_in_recovery() AS lab,
    inet_server_port() AS port`);
  check(target.lab && target.port===db.port && basename(db.root).startsWith('psina-pg-') &&
    resolve(target.root)===resolve(join(db.root,'data')),'wal_not_lab');
  const before=await one(observer,configuration);
  check(Math.floor(before.serverVersionNum/10000)===18,'wal_version');
  const {events}=await one(observer,`SELECT count(*)::int AS events FROM pg_catalog.pg_wait_events
    WHERE (type,name) IN (('IO','WalWrite'),('IO','WalSync'),('LWLock','WALWrite'))`);
  check(events===3,'wal_event_catalog');
  check(before.fsync && before.synchronousCommit==='on' && before.fullPageWrites,'wal_durability');
  // ALTER SYSTEM requires separate, top-level statements. The entire
  // cluster is discarded by withPostgres. No change to durability or WAL.
  await observer.query('ALTER SYSTEM SET track_io_timing = on');
  await observer.query('ALTER SYSTEM SET track_wal_io_timing = on');
  await observer.query("ALTER SYSTEM SET log_line_prefix = '%n '");
  await observer.query('ALTER SYSTEM SET log_checkpoints = on');
  check((await one(observer,'SELECT pg_reload_conf() AS ok')).ok,'wal_reload');
  await visible(db,observer);
  const settings=await one(observer,configuration);
  const expected={...before,trackIoTiming:true,trackWalIoTiming:true,logCheckpoints:true,logEpochPrefix:true};
  check(Object.keys(expected).every(k=>settings[k]===expected[k]) &&
    settings.checkpointTimeoutSec>0 && settings.maxWalSizeMiB>0,'wal_configuration');
  // With these methods the write itself synchronizes WAL. In that case the
  // separate fsync counters can stay zero even with fsync enabled.
  const walSyncInWrite=['open_sync','open_datasync'].includes(settings.walSyncMethod);
  return {...settings,walSyncInWrite,sampleMs,eventCatalogVerified:true};
}

async function collect(observer){
  const {enabled,databaseReset,...row}=await one(observer,counters);
  check(enabled,'wal_tracking_disabled');
  check(databaseReset===null || typeof databaseReset==='string','wal_database_visibility');
  check(Number.isSafeInteger(row.deadlocks) && row.deadlocks>=0,'wal_deadlocks');
  for(const [key,value] of Object.entries(row)){
    if(key==='checkpointerWaitType' || key==='checkpointerWait'){
      check(value===null || /^[A-Za-z][A-Za-z0-9_]{0,62}$/.test(value),'wal_wait');
    }else{
      check(Number.isFinite(value) && value>=0 &&
        (key.endsWith('Ms') || Number.isSafeInteger(value)),'wal_counter');
    }
  }
  return {databaseReset,row:{at:Date.now(),...row}};
}

// Never pass server diagnostics (which can include paths) to the report.
const safe=error=>error instanceof Failure?error:new Failure('wal_observer');

export async function startPg(db){
  const observer=await db.connectAdmin().catch(error=>{throw safe(error);});
  const rows=[];
  let settings,timer,pending,failure,stopping,initialReset;
  function fail(error){
    failure??=safe(error);
    clearInterval(timer);
  }
  observer.on('error',fail);
  function read(){
    return pending??=collect(observer).then(({databaseReset,row})=>{
      // Check the database's reset marker too: a reset from zero to zero
      // cannot be detected from the counter alone. Keep it out of the report.
      if(!rows.length)initialReset=databaseReset;
      check(databaseReset===initialReset && (!rows.length || row.deadlocks>=rows.at(-1).deadlocks),
        'wal_database_reset');
      rows.push(row);
      return row;
    }).catch(error=>{
      fail(error);
      throw failure;
    }).finally(()=>{pending=undefined;});
  }
  async function sample(){
    if(failure)throw failure;
    check(!stopping,'wal_stopped');
    return read();
  }
  async function finish(){
    clearInterval(timer);
    try{
      await pending;
      if(failure)throw failure;
      await read();
      await visible(db,observer);
      const current=await one(observer,configuration);
      check(Object.keys(current).every(k=>current[k]===settings[k]),'wal_settings_changed');
      // The standalone self-test also reaches this check. Read the bigint
      // independently, without creating a deadlock or resetting statistics.
      const probe=await one(observer,`SELECT deadlocks::text AS value,stats_reset::text AS marker
        FROM pg_stat_database WHERE datname=current_database()`);
      const count=Number(probe.value);
      check(probe.marker===initialReset && Number.isSafeInteger(count) &&
        count>=rows.at(-1).deadlocks && String(count)===probe.value,'wal_deadlock_probe');
      if(failure)throw failure;
      return {settings:{...settings,deadlocksVerified:true},rows};
    }catch(error){throw safe(error);}
    finally{await observer.end().catch(error=>{throw safe(error);});}
  }
  try{
    settings=await configure(db,observer);
    await sample();
    // At most one observation in flight. Record the first failure and
    // rethrow it from stop(), even when it came from the periodic timer.
    timer=setInterval(()=>{if(!pending)sample().catch(fail);},sampleMs);
    timer.unref();
    return {sample,stop:()=>stopping??=finish()};
  }catch(error){
    await observer.end().catch(fail);
    throw safe(error);
  }
}
