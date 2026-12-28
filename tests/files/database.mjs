import {randomBytes} from 'node:crypto';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {Client,Pool} from 'pg';
import {withPostgres} from '../../scripts/lab-pg.mjs';
import {restricted} from '../../scripts/operations/rehearsal.mjs';
import {initialize} from '../../files/maintenance.mjs';

// Separate cluster and credentials, including when nested in a PSina lab.
export async function withFiles(test) {
  return withPostgres(async db => {
    const ownerSecret = randomBytes(32).toString('hex');
    const appSecret = randomBytes(32).toString('hex');
    await db.admin.query(`
      CREATE ROLE files_owner LOGIN PASSWORD '${ownerSecret}';
      CREATE ROLE files_app LOGIN PASSWORD '${appSecret}';
      REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
      REVOKE CONNECT ON DATABASE template1 FROM PUBLIC`);
    await db.admin.query('CREATE DATABASE files_lab OWNER files_owner');
    const options = {database:'files_lab',port:db.port,host:'127.0.0.1',ssl:false,
      connectionTimeoutMillis:10000};
    const admin = new Client({...options,user:'files_owner',password:ownerSecret});
    const pool = new Pool({...options,user:'files_app',password:appSecret});
    await admin.connect();
    try {
      await admin.query(`
        REVOKE ALL ON DATABASE files_lab FROM PUBLIC;
        GRANT CONNECT ON DATABASE files_lab TO files_app;
        REVOKE ALL ON SCHEMA public FROM PUBLIC`);
      for (const script of ['store','shares']) {
        await admin.query(await readFile(new URL('../../files/'+script+'.sql',import.meta.url),'utf8'));
      }
      const base = join(db.root,'vault');
      await mkdir(base,{mode:0o700});
      const dir = restricted(base);
      const root = join(dir,'objects'), epochFile = join(dir,'epoch');
      await mkdir(root,{mode:0o700});
      await initialize({admin,root,epochFile});
      const profile = {port:db.port,database:options.database,root,epochFile,passwordFile:join(dir,'service')};
      const ownerProfile = {...profile,passwordFile:join(dir,'operator')};
      await writeFile(profile.passwordFile,appSecret,{mode:0o600,flag:'wx'});
      await writeFile(ownerProfile.passwordFile,ownerSecret,{mode:0o600,flag:'wx'});
      return await test({pool,admin,root,epochFile,db,profile,ownerProfile});
    } finally {
      await pool.end();
      await admin.end();
    }
  });
}
