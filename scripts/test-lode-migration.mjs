// Run the actual paired upgrade tests against an isolated PostgreSQL instance.
// No pre-existing URLs, skip-on-missing service or password in arguments.
import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {resolve} from 'node:path';
import {withPostgres} from './lab-pg.mjs';

await withPostgres(async db=>{
  const password=randomBytes(32).toString('hex');
  await db.admin.query("CREATE ROLE lode_upgrade LOGIN PASSWORD '"+password+"'");
  await db.admin.query('CREATE DATABASE lode_upgrade OWNER lode_upgrade');
  const env={...process.env,LODE_TEST_POSTGRES:
    'postgres://lode_upgrade:'+password+'@127.0.0.1:'+db.port+'/lode_upgrade?sslmode=disable'};
  const result=spawnSync('cargo',['test','--locked','-p','lode-meta','--lib','psina_'],{
    cwd:resolve(process.env.LODE_SOURCE || '../LODEAUDIT/lode'),env,encoding:'utf8',windowsHide:true,timeout:480000});
  const tests=['upgrade_sqlite','upgrade_postgres','policy_and_sessions_copy_to_postgres'];
  if(result.status!==0 || !tests.every(t=>result.stdout.includes('psina_'+t+' ... ok'))) {
    console.error((result.stdout+result.stderr).replaceAll(password,'[hidden]').slice(-2000));
    throw new Error('Paired Lode upgrade checks failed');
  }
  console.log('Lode core 9 -> 10 / PostgreSQL 18.7 and SQLite',tests);
});
