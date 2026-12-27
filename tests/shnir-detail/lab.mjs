// Shnir project fixture. No caller-supplied database or SQL.
import assert from 'node:assert/strict';
import {withProduct} from '../../scripts/product-lab.mjs';

async function verifySchema(db){
  const ledger=await db.migrator.query("SELECT max(version) AS version FROM psina.schema_migrations");
  assert.equal(Number(ledger.rows[0].version)>=46,true);
  assert.equal((await db.migrator.query(
    "SELECT psina.profile_operation('shnir','project','detail.read') AS enabled")).rows[0].enabled,true);
  assert.equal((await db.migrator.query(
    "SELECT 1 FROM psina.access_targets WHERE operation='detail.read'")).rowCount,0);
  const {rows}=await db.migrator.query(`SELECT psina.profile_operation(product,typ,'detail.read') AS ok
    FROM (VALUES ('shnir','summary'),('lode','project'),('potaskuha','project'),('smelter','project')) t(product,typ)`);
  assert.ok(rows.every(r=>r.ok===false));
}

// Use the same callback shape as withProduct. The fixture owns cleanup.
export function withDetailProduct(test){
  assert.equal(typeof test,'function');
  return withProduct(async context=>{
    await verifySchema(context.db);
    return test(context);
  });
}
