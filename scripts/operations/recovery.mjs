// Restore into a newly provisioned, dedicated cluster, never over the source.
import {mkdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {bytes,command,digest,fence,privatePath,requireState as need,same,save,transaction} from './operator.mjs';
import {locked,runtimeFields,schema,structure,tableData} from './backup.mjs';

export async function catalogue(db){
  const result=await db.query(`SELECT i.id,i.product,i.adapter_version,i.status,r.contract_version,
    r.capability_version,r.fingerprint,r.revoked,s.mode,s.pilot
    FROM psina.installations i LEFT JOIN psina.adapter_registry r ON i.id=r.installation_id
    LEFT JOIN psina.adapter_streams s ON i.id=s.installation_id ORDER BY i.id`);
  need(result.rows.every(r=>!r.contract_version || r.contract_version===1 && r.mode),'unknown_product_contract');
  return {adapters:result.rowCount,approval:digest(result.rows)};
}

function installFiles(db,c,files){
  privatePath(dirname(c.target));
  mkdirSync(c.target,{mode:0o700});
  const settings=structuredClone(files.settings);
  const put=(name,data)=>{
    const dest=join(c.target,name);
    save(dest,Buffer.from(data,'base64'));
    return dest;
  };
  settings.database={name:'postgres',port:db.port,password_file:put('runtime',bytes(c.runtime).toString('base64'))};
  for(const name of runtimeFields)if(settings[name])settings[name]=put(name,files.secrets[name]);
  if(settings.time_reference_file){
    need(c.timeReference && bytes(c.timeReference).length,'new_clock_reference_required');
    settings.time_reference_file=c.timeReference;
  }
  if(settings.oidc_key_dir){
    settings.oidc_key_dir=join(c.target,'signing');
    mkdirSync(settings.oidc_key_dir,{mode:0o700});
    for(const [name,data] of Object.entries(files.signing)){
      need(/^[0-9a-f]{64}\.pk8$/.test(name),'invalid_key_file');
      put(join('signing',name),data);
    }
  }
  if(settings.external_dir){
    settings.external_dir=join(c.target,'external');
    mkdirSync(settings.external_dir,{mode:0o700});
    for(const [id,p] of Object.entries(files.external)){
      need(/^[a-z0-9_-]+$/.test(id),'unknown_provider');
      const profile=JSON.parse(Buffer.from(p.profile,'base64'));
      profile.ca_file=put(join('external',id+'.ca'),p.ca);
      profile.secret_file=put(join('external',id+'.secret'),p.secret);
      save(join(settings.external_dir,id+'.json'),JSON.stringify(profile));
    }
  }
  const server=join(c.target,'server.json');
  save(server,JSON.stringify(settings));
  return server;
}

// Existing triggers generate logout notifications and withdraw derived jobs.
// Independent services and builders must lose outstanding grants as well.
export async function resetAuthority(db,relocated){
  await db.query(`
    DELETE FROM psina.external_attempts;
    DELETE FROM psina.sessions;
    UPDATE psina.oidc_grants SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL;
    UPDATE psina.principals SET epoch=epoch+1,version=version+1 WHERE status<>'retired';
    UPDATE psina.enrollments SET status='cancelled' WHERE status='issued';
    UPDATE psina.reset_requests SET status='cancelled' WHERE status IN ('issued','identified');
    DELETE FROM psina.emergency WHERE ticket IS NOT NULL;
    UPDATE psina.adapter_links SET status='cancelled' WHERE status IN ('pending','proven','consented');
    WITH stopped AS (
      UPDATE psina.machine_grants SET revoked_at=clock_timestamp(),generation=nextval('psina.grant_generation')
      WHERE revoked_at IS NULL RETURNING grant_id,generation
    )
    INSERT INTO psina.machine_events(grant_id,generation,outcome)
      SELECT grant_id,generation,'withdrawn.recovery' FROM stopped;
    UPDATE psina.machine_decisions SET lease_until=least(lease_until,clock_timestamp()) WHERE receipt_id IS NULL;
    SELECT psina.queue_adapter(installation_id,'recovery') FROM psina.adapter_streams;
    UPDATE psina.adapter_streams SET last_contact=NULL,last_sync=NULL;
    INSERT INTO psina.auth_events(action,reason) VALUES ('recovery','generation_changed')
  `);
  // A local pathname is part of an external profile's pinned fingerprint.
  if(relocated)await db.query("UPDATE psina.external_sources SET status='staged',tested=false WHERE status<>'disabled'");
  const check=await db.query(`SELECT EXISTS(SELECT FROM psina.memberships m
      JOIN psina.local_accounts a ON m.principal_id=a.principal_id
      JOIN psina.factors f ON a.principal_id=f.principal_id
      JOIN psina.principals p ON p.id=a.principal_id
      WHERE m.role='owner' AND m.project_id IS NULL AND m.starts_at<=now() AND m.ends_at IS NULL
      AND m.status='active' AND p.status='active' AND psina.method_allowed(p.id,'local',true))
    AND NOT EXISTS(SELECT FROM psina.machine_grants WHERE revoked_at IS NULL)
    AND NOT EXISTS(SELECT FROM psina.sessions)
    AND NOT EXISTS(SELECT FROM psina.oidc_grants WHERE revoked_at IS NULL)
    AND NOT EXISTS(SELECT FROM psina.adapter_streams WHERE last_ack>=sequence) AS safe`);
  need(check.rows[0].safe,'recovery_checks_failed');
}

export async function loadImage(db,c,image){
  return transaction(db,async()=>{
    need(same(await schema(db),image.ledger),'incompatible_schema');
    const objects=await structure(db);
    need(same(objects,image.objects),'schema_shape_mismatch');
    const fresh=await tableData(db,objects);
    const seeded=new Set(['login_rules']);
    if(Object.hasOwn(fresh,'service_types')){
      need((await db.query('SELECT psina.registry_pristine() AS clean')).rows[0].clean,'nonempty_target');
      for(const name of ['service_types','service_revisions','service_operations'])seeded.add(name);
    }
    for(const obj of objects){
      if(obj.kind==='r' && !seeded.has(obj.name))need(fresh[obj.name]==='[]','nonempty_target');
    }
    const names=objects.filter(o=>o.kind==='r').map(o=>'psina."'+o.name+'"').join(',');
    // Do not fire business actions while replaying historical data. Restore
    // normal trigger semantics before comparing and invalidating credentials.
    await db.query("SET LOCAL session_replication_role='replica'; TRUNCATE "+names);
    for(const {name,columns,kind} of objects){
      const table='psina."'+name+'"';
      if(kind==='S'){
        await db.query("SELECT setval($1::regclass,($2::jsonb->0->>'last_value')::bigint,($2::jsonb->0->>'is_called')::boolean)",
          [table,image.tables[name]]);
      }else if(image.tables[name]!=='[]'){
        const fields=columns.map(id=>'"'+id+'"').join(',');
        await db.query('INSERT INTO '+table+' ('+fields+') OVERRIDING SYSTEM VALUE SELECT '+fields+
          ' FROM jsonb_populate_recordset(NULL::'+table+',$1::jsonb)',[image.tables[name]]);
      }
    }
    await db.query("SET LOCAL session_replication_role='origin'");
    const restored=await tableData(db,objects);
    for(const {name} of objects)need(restored[name]===image.tables[name],'row_mismatch');
    const products=await catalogue(db);
    need(c.approval===products.approval,'product_review_required');
    await resetAuthority(db,true);
    const server=installFiles(db,c,image.files);
    return {server,adapters:products.adapters,sameData:true,oldGrantsRevoked:true};
  });
}
export async function restore(db,c){
  const start=Date.now();
  await fence(db);
  return locked(c,async({read,consume})=>{
    const {image,h,baseTime}=read();
    need(h.status==='sealed','unconfirmed_head');
    const source=(await db.query('SELECT system_identifier::text AS id FROM pg_control_system()')).rows[0].id;
    need(source!==image.source,'source_is_target');
    const result=await loadImage(db,c,image);
    // Consume on independent storage before ever enabling the application.
    // A crash in this window leaves a complete but isolated installation.
    consume(h);
    await db.query('ALTER ROLE psina_app LOGIN');
    return {...result,baseTime,confirmedAt:h.at,rpoMs:Math.max(0,start-h.at),restoreMs:Date.now()-start};
  });
}
await command(import.meta.url,{
  catalogue,
  restore:async(db,c)=>{const {server,...report}=await restore(db,c);return report}
});
