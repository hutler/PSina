import {setTimeout as delay} from 'node:timers/promises';
import {readFileSync} from 'node:fs';
import {check} from '../../../scripts/load/common.mjs';

// Change only the heartbeat in this private fixture. All four RPCs must
// have reached the same locked row while its old version still looks fresh.
export async function race(db,read){
  // Both cases run on a private withAccounts cluster. Restore the candidate
  // before the revocation test. Neither script changes the migration ledger.
  const sql=name=>readFileSync(new URL('../../../migrations/'+name,import.meta.url),'utf8');
  const {rows:[{current}]}=await db.admin.query(
    "SELECT pg_get_functiondef('psina.check_adapter(text,jsonb,bytea)'::regprocedure) AS current");
  check(current.includes('INTO STRICT refresh_contact'),'candidate_not_installed');
  const previous=sql('045_parallel_checks.sql').split('CREATE OR REPLACE FUNCTION psina.adapter_rpc')[0];
  check(previous.includes('FUNCTION psina.check_adapter('),'baseline_function');
  try{
    await db.migrator.query(previous);
    await rounds(db,read,true);
  }finally{await db.migrator.query(current)}
  await rounds(db,read,false);
}

async function rounds(db,read,baseline){
  const readers=await Promise.all(Array.from({length:4},()=>db.connect('psina_app',db.appPassword)));
  const gate=db.migrator;
  let deadlocks=0,passed=0;
  try{
    for(let i=0;i<12;i++){
      await gate.query("UPDATE psina.adapter_streams SET last_contact=clock_timestamp()+interval '5 minutes' WHERE installation_id='load'");
      await gate.query('BEGIN');
      await gate.query("UPDATE psina.adapter_streams SET last_contact=clock_timestamp() WHERE installation_id='load'");
      const results=Promise.allSettled(readers.map(read));
      const deadline=performance.now()+4000;
      for(;;){
        const {rows:[{waiting}]}=await db.admin.query(
          'SELECT bool_and(cardinality(pg_blocking_pids(pid))>0) AS waiting FROM unnest($1::int[]) AS p(pid)',
          [readers.map(c=>c.processID)]);
        if(waiting)break;
        check(performance.now()<deadline,'reader_barrier');
        await delay(5);
      }
      // The writer's new timestamp expires while every reader waits.
      // No wall-clock assumptions about the Node and PostgreSQL clocks.
      await gate.query('SELECT pg_sleep(0.30)');
      await gate.query('COMMIT');
      for(const row of await results){
        if(row.status==='fulfilled'){passed++;continue}
        const e=row.reason;
        check(e.code==='40P01' && e.where?.includes('check_adapter') &&
          /adapter_streams[\s\S]*FOR UPDATE/i.test(e.where),'unexpected_conflict');
        deadlocks++;
      }
      if(baseline && deadlocks)break;
    }
  }finally{
    await gate.query('ROLLBACK');
    await Promise.all(readers.map(c=>c.end()));
  }
  console.log(JSON.stringify({test:'T227-upgrade',baseline,deadlocks,passed}));
  check(baseline?deadlocks>0:deadlocks===0 && passed===48,'upgrade_race');
}
