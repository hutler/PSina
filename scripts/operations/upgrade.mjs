// Blue/green release change. The old cluster and binary remain untouched
// during staging and migration. A rollback is permitted only before cutover.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {chmodSync,closeSync,fsyncSync,openSync,renameSync,writeSync,existsSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {bytes,command,connect,fence,privatePath,requireState as need,same,save,sha,transaction} from './operator.mjs';
import {locked,record,runtime,schema,tableData} from './backup.mjs';
import {catalogue,loadImage,resetAuthority} from './recovery.mjs';
import {supervised,ownerLogin} from './launch.mjs';

const exe=process.platform==='win32'?'psina.exe':'psina';
const binary=release=>{
  const data=bytes(release.binary,512*1024*1024);
  need(sha(data)===release.sha256,'binary_mismatch');
  return data;
};
export async function compatible(db,release,approval){
  const ledger=await schema(db);
  need(ledger.length===release.history.length &&
    ledger.every((row,i)=>row.checksum===release.history[i]),'incompatible_schema');
  need((await catalogue(db)).approval===approval,'product_review_required');
  binary(release);
}
function stage(c,afterFirstWrite){
  const data=binary(c.candidate);
  privatePath(c.slot);
  const target=join(c.slot,exe),partial=target+'.partial';
  need(!existsSync(target),'slot_not_empty');
  const fd=openSync(partial,'wx',0o700);
  try{
    let offset=0;
    while(offset<data.length){
      const size=writeSync(fd,data,offset,Math.min(data.length-offset,65536));
      need(size>0,'write_failed');
      if(offset===0)afterFirstWrite?.();
      offset+=size;
    }
    fsyncSync(fd);
  }finally{closeSync(fd)}
  if(process.platform!=='win32')chmodSync(partial,0o700);
  renameSync(partial,target);
  const release={...c.candidate,binary:target};
  binary(release);
  return release;
}
async function migrate(release,profile,afterStart){
  const child=spawn(release.binary,['migrate',profile],{windowsHide:true,stdio:'ignore',timeout:120000});
  const stopped=once(child,'close').catch(()=>[1]);
  try{await afterStart?.()}catch(e){child.kill();await stopped;throw e}
  need((await stopped)[0]===0,'migration_failed');
}
async function probe(db,c,release,server){
  await compatible(db,release,c.approval);
  const cfg=JSON.parse(bytes(server));
  need(cfg.database.port===db.port && /^127\.\d+\.\d+\.\d+$/.test(cfg.server_name),'isolated_probe_required');
  // No adapter listener during the probe and no externally routable endpoint.
  cfg.listen=cfg.server_name+':0';
  delete cfg.adapter_listen;
  delete cfg.adapter_ca_file;
  const local=join(dirname(c.active),'probe-'+randomUUID()+'.json');
  privatePath(c.proof);
  save(local,JSON.stringify(cfg));
  await db.query('ALTER ROLE psina_app LOGIN');
  try{
    const id=await supervised(release.binary,local,live=>ownerLogin(live,JSON.parse(bytes(c.proof))));
    need(id===c.ownerId,'owner_mismatch');
  }finally{await fence(db)}
}
async function activate(db,c,release,server,consume,h){
  privatePath(dirname(c.active));
  await probe(db,c,release,server);
  consume(h);
  save(c.active,JSON.stringify({release,server}),true);
  await db.query('ALTER ROLE psina_app LOGIN');
  return {schema:release.history.length,sha256:release.sha256,login:true};
}

export async function upgrade(blue,green,c,hooks={}){
  await compatible(blue,c.prior,c.approval);
  need(c.candidate.history.length>c.prior.history.length &&
    c.prior.history.every((x,i)=>c.candidate.history[i]===x),'incompatible_upgrade');
  binary(c.candidate);
  const migration=JSON.parse(bytes(c.migration));
  need(blue.port!==green.port && migration.port===green.port && migration.name==='postgres','wrong_target');
  await fence(blue);
  await fence(green);
  await record(blue,c);
  await record(blue,c,'seal');
  return locked(c,async({read,consume})=>{
    const {h,image}=read();
    need(h.status==='sealed','unconfirmed_head');
    const release=stage(c,hooks.afterFirstWrite);
    const {server}=await loadImage(green,c,image);
    await migrate(release,c.migration,hooks.afterStart);
    return activate(green,c,release,server,consume,h);
  });
}
export async function rollback(blue,c){
  await compatible(blue,c.prior,c.approval);
  await fence(blue);
  return locked(c,async({read,consume})=>{
    const {image,h}=read();
    need(h.status==='sealed','unconfirmed_head');
    await transaction(blue,async()=>{
      const origin=await blue.query('SELECT system_identifier::text AS id FROM pg_control_system()');
      need(origin.rows[0].id===image.source && same(await schema(blue),image.ledger),'wrong_source');
      const providers=(await blue.query('SELECT id FROM psina.external_sources ORDER BY id')).rows;
      need(same(runtime(c.server,providers),image.files),'changed_configuration');
      const current=await tableData(blue,image.objects);
      for(const {name} of image.objects)need(current[name]===image.tables[name],'changed_source');
      await resetAuthority(blue,false);
    });
    return activate(blue,c,c.prior,c.server,consume,h);
  });
}
await command(import.meta.url,{
  upgrade:async(blue,c)=>{
    const green=await connect(c.greenAdmin);
    try{return await upgrade(blue,green,c)}finally{await green.end()}
  },rollback,
  check:async(db,c)=>{
    const {release}=JSON.parse(bytes(c.active));
    await compatible(db,release,c.approval);
    return {compatible:true,schema:release.history.length,sha256:release.sha256};
  }
});
