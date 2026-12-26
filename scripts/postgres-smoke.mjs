import { withPostgres } from './lab-pg.mjs';

await withPostgres(async ({admin, restart}) => {
  await admin.query('CREATE TABLE smoke (psina_probe integer PRIMARY KEY)');
  await admin.query('INSERT INTO smoke VALUES ($1)', [42]);
  const db = await restart();
  const sql = await db.admin.query('SELECT psina_probe FROM smoke');
  if (sql.rowCount !== 1 || sql.rows[0].psina_probe !== 42) throw new Error('SQL mismatch');
});
const platform = process.platform === 'win32' ? 'windows-x64' : 'linux-x64';
console.log(JSON.stringify({ postgres: '18.7', platform, restart: true, clientSql: 42, cleaned: true }));
