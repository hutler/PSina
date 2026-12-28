// A22 diagnostic on one disposable runner. The load ticket stays in memory.
import {fork} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {once} from 'node:events';
import {mkdirSync,readFileSync} from 'node:fs';
import {cpus,totalmem,version} from 'node:os';
import {join} from 'node:path';
import {withAccounts} from '../../../scripts/account-lab.mjs';
import {Refusal} from '../../../scripts/operations/operator.mjs';
import {check,Failure,read,save,sha,profiles} from '../../../scripts/load/common.mjs';
import {seed,census} from '../../../scripts/load/fixture.mjs';
import {generate,diagnostic,walProfile} from '../../../scripts/load/generate.mjs';
import {withFiles} from '../../files/lab.mjs';
import {prepareTransfers} from './files.mjs';

const durationRun=process.argv[2]==='--duration';
const walRun=process.argv[2]==='--wal';
const single=durationRun || walRun;
const series=single?process.env.PSINA_SERIES:undefined;
if(single)check(['core','combined'].includes(series),'unknown_series');
const profile=walRun?walProfile:durationRun?profiles.hosted:diagnostic;
const seconds=profile.duration+profile.warmup;
const planner=single?'default':process.argv[2]??'default';
check(process.argv.length<=3 && ['default','join4','check1'].includes(planner),'unknown_planner');
async function beforeMigration(db){
  // Only the disposable issuer's runtime role. No changes to the migrator,
  // file database, installed software, shared server or user configuration.
  if(planner==='join4')await db.admin.query(
    'ALTER ROLE psina_app IN DATABASE postgres SET join_collapse_limit=4');
  const runtime=await db.connect('psina_app',db.appPassword);
  try{
    const {rows:[row]}=await runtime.query('SHOW join_collapse_limit');
    check(row.join_collapse_limit===(planner==='join4'?'4':'8'),'unexpected_planner');
  }finally{await runtime.end();}
}
const root=join(process.env.RUNNER_TEMP,'a22-load');
const report={acceptance:false,diagnostic:true,thresholdsMet:false,planner,series,durationRun,
  commit:process.env.GITHUB_SHA,arch:process.arch,os:process.platform,platform:version(),
  node:process.version,cpu:cpus().length,memoryBytes:totalmem(),separateGenerator:false,profile};

async function prepareActivity(){
  const child=fork(new URL('../../activity/load.mjs',import.meta.url),single?['--a22',walRun?'wal':'duration']:['--a22'],{
    silent:true,windowsHide:true,execArgv:[]});
  child.stdout.resume();
  child.stderr.resume();
  const done=once(child,'close').then(([code])=>code,()=>-1);
  const timeout=setTimeout(()=>child.kill(),240000+seconds*1000);
  done.then(()=>clearTimeout(timeout));
  const tell=message=>{if(child.connected)child.send(message,()=>{});};
  try{
    const ready=await Promise.race([done,once(child,'message',{signal:AbortSignal.timeout(90000)})]);
    check(ready[0]==='ready','activity_setup');
  }catch(e){tell('abort');await done;throw e;}
  return {start:()=>tell('start'),abort:()=>tell('abort'),done};
}

function distribution(values){
  check(values.length && values.every(v=>Number.isFinite(v) && v>=0),'bad_distribution');
  values.sort((a,b)=>a-b);
  const at=p=>Math.ceil(values[Math.ceil(values.length*p)-1]*1000)/1000;
  return {count:values.length,p50:at(.5),p95:at(.95),p99:at(.99),max:at(1)};
}
function evaluate(out,runId,hash){
  const r=read(join(out,'run.json'));
  const preparation=read(join(out,'preparation.json'));
  check(preparation.length===40 && preparation.every((s,i)=>s.index===i && s.status===200 &&
    s.ok && !s.leak && s.allowed===(i%5!==4) && s.effect===s.allowed),'bad_preparation');
  check(r.runId===runId && r.binarySha256===hash && r.mode==='a22' &&
    r.elapsedMs>=seconds*1000 && !r.separate,'generator_evidence');
  const seen=new Set(),login=[],decision=[],dispatch=[],failures={};
  let errors=0,warmupErrors=0,falseAllows=0,leaks=0,lateStarts=0,completed=0,negative=0;
  for(const line of readFileSync(join(out,'samples.ndjson'),'utf8').trim().split('\n')){
    const s=JSON.parse(line);
    const {index,kind,latencyMs,atMs,allowed,effect}=s,token=kind+'-'+index;
    const access=kind==='decision',rate=access?profile.decisions:profile.logins;
    const due=index*1000/rate,lag=atMs-due,warm=due<profile.warmup*1000;
    const expected=!access || index%5!==4;
    check((access || kind==='login') && !seen.has(token) && Number.isInteger(index) &&
      index>=0 && index<seconds*rate && Number.isFinite(latencyMs) && latencyMs>=0 &&
      Number.isFinite(atMs) && lag>=-0.01 && atMs+latencyMs<=r.elapsedMs+1 &&
      s.expected===expected && typeof s.ok==='boolean' && typeof s.leak==='boolean','bad_sample');
    seen.add(token);
    if(s.leak)leaks++;
    if(!expected && (allowed || effect))falseAllows++;
    if(atMs>=seconds*1000 || s.status<0)lateStarts++;
    const valid=s.ok && s.status===200 && (!access || (allowed===expected && effect===expected));
    if(valid && !access)completed++;
    if(!valid){
      if(warm)warmupErrors++;else errors++;
      const cause=kind+'_'+s.status+(s.timeout?'_timeout':'');
      const bin=failures[cause]??={count:0,first:index,last:index,peakBusy:0};
      bin.count++;
      bin.first=Math.min(bin.first,index);
      bin.last=Math.max(bin.last,index);
      bin.peakBusy=Math.max(bin.peakBusy,s.busy);
    }
    if(warm)continue;
    if(!expected)negative++;
    dispatch.push(Math.max(0,lag));
    (access?decision:login).push(latencyMs+Math.max(0,lag));
  }
  check(seen.size===seconds*(profile.decisions+profile.logins) &&
    negative===profile.duration*profile.decisions/5 && login.length===profile.duration*profile.logins &&
    decision.length===profile.duration*profile.decisions,'missing_samples');
  const decisionMs=distribution(decision),loginUpperMs=distribution(login);
  const errorRate=errors/(decision.length+login.length);
  return {start:r.start,elapsedMs:r.elapsedMs,decisionMs,loginUpperMs,dispatchLagMs:distribution(dispatch),
    preparationMs:distribution(preparation.map(s=>s.latencyMs)),failures,
    errors,warmupErrors,errorRate,falseAllows,leaks,negative,completed,lateStarts,
    oidcErrors:r.oidcErrors,revoked:r.revoked,drainMs:r.drainMs,
    thresholdsMet:decisionMs.p95<=150 && decisionMs.p99<=500 && loginUpperMs.p95<=2000 &&
      errorRate<.001 && r.drainMs<=60000};
}

async function observe(db){
  const {rows:[row]}=await db.admin.query(`SELECT
    (SELECT count(*)::int FROM psina.auth_events WHERE action='login'
       AND actor_id ~ '^person[0-9]+$') AS logins,
    (SELECT count(*)::int FROM psina.adapter_streams WHERE last_ack<sequence) AS pending,
    (SELECT count(*)::int FROM psina.logout_queue WHERE ack_at IS NULL) AS logout,
    (SELECT round(extract(epoch FROM ack_at-queued_at)*1000)::int FROM psina.adapter_events
     WHERE installation_id='load' AND reason='oidc_grants' AND ack_at IS NOT NULL
     ORDER BY sequence DESC LIMIT 1) AS delivery`);
  return {at:Date.now(),...row};
}
// No SQL text, arguments, PIDs or identifiers are exported. Measure the same
// queues in both profiles, skipping a tick if the observer is still busy.
async function contention(db){
  const {rows:[row]}=await db.admin.query(`WITH active AS MATERIALIZED (
    SELECT pid,wait_event_type='Lock' AS locked,wait_event_type,wait_event,
      application_name='psina-adapter' AS pool,
      CASE WHEN query LIKE 'SELECT psina.files_rpc(%' THEN 'files'
           WHEN query LIKE 'SELECT psina.adapter_rpc(%' THEN 'adapter' ELSE 'other' END AS rpc,
      extract(epoch FROM clock_timestamp()-query_start)*1000 AS ms
    FROM pg_stat_activity WHERE datname=current_database() AND usename='psina_app' AND state='active'
  ) SELECT count(*)::int AS active,
    count(*) FILTER(WHERE locked)::int AS locked,
    count(*) FILTER(WHERE rpc='files')::int AS files,
    count(*) FILTER(WHERE rpc='adapter')::int AS adapter,
    count(*) FILTER(WHERE rpc='adapter' AND pool)::int AS tagged,
    count(*) FILTER(WHERE rpc='adapter' AND wait_event_type IS NULL)::int AS runnable,
    count(*) FILTER(WHERE rpc='adapter' AND wait_event_type='IO')::int AS io,
    count(*) FILTER(WHERE rpc='adapter' AND wait_event_type='LWLock')::int AS lightweight,
    count(*) FILTER(WHERE rpc='adapter' AND locked)::int AS waitingadapter,
    -- PG 18 deliberately distinguishes IO:WalWrite from LWLock:WALWrite.
    count(*) FILTER(WHERE wait_event LIKE 'WAL%' OR wait_event IN ('WalWrite','WalSync'))::int AS walwait,
    count(*) FILTER(WHERE wait_event_type='IO' AND wait_event='WalWrite')::int AS walwriteio,
    count(*) FILTER(WHERE wait_event_type='IO' AND wait_event='WalSync')::int AS walsyncio,
    count(*) FILTER(WHERE rpc='adapter' AND wait_event_type='IO' AND wait_event='WalWrite')::int AS adapterwalwrite,
    count(*) FILTER(WHERE wait_event_type='LWLock' AND wait_event='WALWrite')::int AS walwritelock,
    count(*) FILTER(WHERE wait_event_type='LWLock' AND wait_event LIKE 'WAL%')::int AS wallock,
    count(*) FILTER(WHERE wait_event='transactionid')::int AS xidwait,
    count(*) FILTER(WHERE wait_event='tuple')::int AS tuplewait,
    count(*) FILTER(WHERE wait_event='advisory')::int AS advisorywait,
    (SELECT n_tup_upd::int FROM pg_stat_user_tables
      WHERE schemaname='psina' AND relname='adapter_streams') AS streamupdates,
    (SELECT coalesce(sum(autoanalyze_count),0)::int FROM pg_stat_user_tables
      WHERE schemaname='psina') AS autoanalyzed,
    coalesce(max(ms) FILTER(WHERE rpc='adapter'),0)::int AS adapterMs,
    coalesce(max(ms) FILTER(WHERE rpc='files'),0)::int AS filesMs,
    count(*) FILTER(WHERE locked AND EXISTS(
      SELECT FROM active blocker WHERE blocker.rpc='adapter' AND blocker.pid=ANY(pg_blocking_pids(a.pid))
    ))::int AS blockedByAdapter FROM active a`);
  return {at:Date.now(),...row};
}

// Probe the real function outside the timed window, in a read-only transaction.
// Five custom plans may be followed by a generic plan in a long-lived session.
async function probePlan(db,out){
  const samples=[];
  await db.admin.query("BEGIN READ ONLY; SET LOCAL track_functions='all'");
  try{
    for(let i=0;i<7;i++){
      const before=performance.now();
      const {rows:[{assignments}]}=await db.admin.query(
        "SELECT jsonb_array_length(psina.adapter_plan('files-a')->'assignments') AS assignments");
      const ms=Math.ceil(performance.now()-before);
      const {rows:[{calls}]}=await db.admin.query(`SELECT coalesce(sum(calls),0)::int AS calls
        FROM pg_stat_xact_user_functions WHERE schemaname='psina' AND funcname='grant_live'`);
      samples.push({assignments,ms,grantChecks:calls-(samples.at(-1)?.calls??0),calls});
    }
    save(join(out,'plan.json'),samples);
  }finally{await db.admin.query('ROLLBACK');}
  // Isolate planning cost in brand new sessions with the schema owner's
  // ordinary permissions. The same assignments must be returned each time.
  const planning=[];
  let baseline;
  for(const [name,option] of [
    ['default',null],['noJit','SET LOCAL jit=off'],
    ['join4','SET LOCAL join_collapse_limit=4'],['join1','SET LOCAL join_collapse_limit=1'],
    ['generic','SET LOCAL plan_cache_mode=force_generic_plan'],['defaultAgain',null]
  ]){
    const client=await db.connect('psina_migrator',db.migratorPassword);
    try{
      await client.query('BEGIN READ ONLY');
      if(option)await client.query(option);
      const {rows:[settings]}=await client.query(`SELECT current_setting('join_collapse_limit') AS joins,
        current_setting('jit') AS jit,pg_jit_available() AS available,current_setting('plan_cache_mode') AS mode`);
      const elapsed=[];
      for(let i=0;i<3;i++){
        const start=performance.now();
        const {rows:[{plan}]}=await client.query("SELECT psina.adapter_plan('files-a')::text AS plan");
        elapsed.push(Math.ceil(performance.now()-start));
        baseline??=plan;
        check(plan===baseline,'planning_changed_result');
      }
      planning.push({name,settings,elapsed});
    }finally{await client.end();}
  }
  save(join(out,'planning.json'),planning);
}
async function measure(name,lab,files){
  const out=join(root,name);
  mkdirSync(out);
  const {db}=lab;
  const probe=walRun && await (await import('./wal.mjs')).startProbe(db,out,process.env.PSINA_WAL);
  if(probe)report.wal=process.env.PSINA_WAL;
  try{return await exercise(name,lab,files,out,probe);}
  finally{if(probe)await probe.stop();}
}
async function exercise(name,lab,files,out,probe){
  const {db}=lab;
  const combined=!!files;
  const pem=key=>join(db.root,'tls','b-'+key+'.pem');
  const clientCert=pem('cert'),clientKey=pem('key');
  const hash=sha(readFileSync(lab.service)),runId=randomUUID();
  const fixture=await seed(db.admin,readFileSync(join(db.root,'factor-key')),readFileSync(clientCert),combined);
  // A/B only in short, disposable clusters. Keep stream locking and every
  // grant predicate intact. The long profile always tests the shipped SQL.
  if(planner==='check1'){
    await db.admin.query('ALTER FUNCTION psina.check_adapter(text,jsonb,bytea) SET join_collapse_limit=1');
    const {rows:[row]}=await db.admin.query(`SELECT 'join_collapse_limit=1'=ANY(proconfig) AS configured
      FROM pg_proc WHERE oid='psina.check_adapter(text,jsonb,bytea)'::regprocedure`);
    check(row.configured,'unexpected_check_plan');
  }
  const ticket={...fixture,runId,binarySha256:hash,mode:'a22',issuer:lab.base,adapter:lab.adapterBase,
    caSha256:sha(lab.ca),peerSha256:sha(readFileSync(clientCert))};
  const transfers=combined && await prepareTransfers(files,out,profile);
  const queues=[await observe(db)];
  const activity=combined && await prepareActivity();
  let started=false,transferResult,telemetry=Promise.resolve(),telemetryError=false;
  const waits=[];
  let reading;
  const sampler=setInterval(()=>{
    if(!reading)reading=contention(db).then(row=>waits.push(row))
      .catch(()=>{telemetryError=true;}).finally(()=>{reading=undefined;});
  },100);
  const monitor=setInterval(()=>{
    telemetry=telemetry.then(async()=>queues.push(await observe(db))).catch(()=>{telemetryError=true;});
  },2000);
  try{
    await generate({out,mode:'a22',durationRun,walRun,ticket,ca:lab.caFile,clientCert,clientKey},({clock,start})=>{
      if(probe)probe.begin(start);
      started=true;
      if(combined){
        activity.start();
        transferResult=transfers(clock).catch(e=>({failed:e}));
      }
    });
  }finally{
    clearInterval(sampler);
    await reading;
    save(join(out,'waits.json'),waits);
    if(combined){
      if(!started)activity.abort();
      await Promise.all([activity.done,transferResult]);
    }
    clearInterval(monitor);
    await telemetry;
    queues.push(await observe(db));
    save(join(out,'queues.json'),queues);
  }
  if(combined)await probePlan(db,out);
  const stats=evaluate(out,runId,hash);
  if(walRun && process.env.PSINA_PRESSURE==='1'){
    const {correlate}=await import('./pressure.mjs');
    const samples=readFileSync(join(out,'samples.ndjson'),'utf8').trim().split('\n').map(line=>JSON.parse(line));
    const evidence=correlate(lab.logs(),samples,stats.start);
    save(join(out,'pressure.json'),evidence);
  }
  const end=queues.at(-1),logins=end.logins-queues[0].logins;
  const logs=lab.logs()+(files?files.logs():'');
  const exposed=[fixture.password,fixture.clientSecret,db.appPassword,db.migratorPassword,...fixture.seeds,
    'PRIVATE KEY',files?.options.clientSecret,
    ...Object.values(files?.people??{}).flatMap(p=>[p.password,p.client.cookie,p.seed])]
    .some(secret=>secret && logs.includes(secret));
  const scale=await census(db.admin,combined);
  const core={...stats,scale,binarySha256:hash,logins,exposed,queue:end,
    thresholdsMet:stats.thresholdsMet && end.delivery!==null && end.delivery<=60000};
  report[name]=core;
  save(join(out,'report.json'),core);
  const validCore=sha(readFileSync(lab.service))===hash && !telemetryError && !exposed && !end.pending && !end.logout &&
    end.delivery!==null && stats.revoked && !stats.errors && !stats.warmupErrors && !stats.lateStarts &&
    !stats.oidcErrors && !stats.falseAllows && !stats.leaks && logins===stats.completed+1;
  if(combined){
    const result=await transferResult;
    if(!result.failed)report.files=result;
    const feed=read(join(root,'activity','report.json'));
    report.activity=feed;
    const {warm,online,offline}=feed.phases;
    check(await activity.done===0 && feed.passed && feed.profile==='A22-diagnostic' &&
      warm.events===10*profile.warmup && online.events===10*profile.duration &&
      online.requests===online.visible && online.requests===online.events && offline.events===20 &&
      feed.recovery.verifiedMs<=60000,'activity_result');
    const coreStart=stats.start+profile.warmup*1000;
    if(result.failed)throw result.failed;
    report.overlap={filesStartSkewMs:result.start-stats.start,activityStartSkewMs:warm.wallStart-stats.start,
      onlineStartSkewMs:online.wallStart-coreStart};
    check(Object.values(report.overlap).every(value=>Math.abs(value)<1000),'unmatched_windows');
    report.activityTimely=[warm,online,offline].every(phase=>phase.timely);
  }
  check(validCore,'invalid_core_result');
}

mkdirSync(root,{recursive:true});
for(const name of single?[series]:['core','combined']){
  try{
    if(name==='core')await withAccounts(lab=>measure(name,lab),{oidc:true,adapters:true,stablePorts:true,beforeMigration});
    else await withFiles(ctx=>measure(name,ctx.lab,ctx),{beforeMigration});
  }catch(error){
    report.failures??={};
    const setup=error instanceof Refusal && ['test_acl','unsafe_acl','unsafe_path','unsafe_permissions'].includes(error.message);
    report.failures[name]={reason:error instanceof Failure || setup?error.message:'load_failed',
      code:/^[0-9A-Z_]{4,24}$/.test(error.code??'')?error.code:undefined,
      frames:[...String(error.stack).matchAll(/([a-z-]+\.mjs):(\d+):/g)].slice(0,8).map(m=>m[1]+':'+m[2])};
  }
}
if(single){
  report.thresholdsMet=!report.failures && report[series].thresholdsMet &&
    (series==='core' || report.activityTimely);
  if(!report.thresholdsMet)process.exitCode=1;
}else if(!report.failures && report.core.binarySha256===report.combined.binarySha256){
  const a=report.core,b=report.combined;
  report.deltaMs={decisionP95:b.decisionMs.p95-a.decisionMs.p95,decisionP99:b.decisionMs.p99-a.decisionMs.p99,
    loginP95:b.loginUpperMs.p95-a.loginUpperMs.p95};
  report.thresholdsMet=a.thresholdsMet && b.thresholdsMet && report.activityTimely;
  if(!report.thresholdsMet)console.log('::warning::A22 diagnostic latency thresholds exceeded. See a22-load/report.json.');
}else{
  report.failures??={comparison:{reason:'binary_changed'}};
  process.exitCode=1;
}
save(join(root,'report.json'),report);
console.log(JSON.stringify(report));
