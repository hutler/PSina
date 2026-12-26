// An online base and ordered changed-table images. Only a fenced final image
// is an authority for recovery. The independent head must never be restored.
import {createCipheriv,createDecipheriv,randomBytes,randomUUID} from 'node:crypto';
import {existsSync,mkdirSync,rmdirSync,readdirSync,lstatSync,realpathSync} from 'node:fs';
import {join,dirname,relative,isAbsolute,sep} from 'node:path';
import {bytes,command,digest,fence,privatePath,requireState as need,same,save,sha,transaction} from './operator.mjs';

const file=(c,n)=>join(c.archive,n===0?'base.psina':'journal-'+n+'.psina');
const outside=(dir,path)=>{const r=relative(dir,path);return isAbsolute(r)||r==='..'||r.startsWith('..'+sep)};
function key(c){
  privatePath(c.keyFile);
  privatePath(dirname(c.authority));
  const k=bytes(c.keyFile,32);
  need(k.length===32 && isAbsolute(c.archive) && realpathSync.native(c.archive)===c.archive &&
    lstatSync(c.archive).isDirectory() && outside(c.archive,c.authority) &&
    outside(c.archive,c.keyFile) && c.authority!==c.keyFile,'storage_separation');
  return k;
}
function encrypt(k,purpose,body){
  const iv=randomBytes(12);
  const cipher=createCipheriv('aes-256-gcm',k,iv,{authTagLength:16});
  cipher.setAAD(Buffer.from('PSina/v1/'+purpose));
  const data=Buffer.concat([cipher.update(JSON.stringify(body),'utf8'),cipher.final()]);
  return Buffer.concat([iv,cipher.getAuthTag(),data]);
}
function decrypt(k,purpose,raw){
  try{
    const decipher=createDecipheriv('aes-256-gcm',k,raw.subarray(0,12),{authTagLength:16});
    decipher.setAAD(Buffer.from('PSina/v1/'+purpose));
    decipher.setAuthTag(raw.subarray(12,28));
    return JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)),decipher.final()]));
  }catch{need(false,'authentication_failed')}
}
function head(c,k){
  need(existsSync(c.authority),'authority_missing');
  const h=decrypt(k,'head',bytes(c.authority));
  need(Number.isSafeInteger(h.seq) && h.seq>=0 && h.seq<=10000,'authority_invalid');
  return h;
}
function checkChain(c,k){
  const h=head(c,k);
  let previous=null,image,baseTime;
  for(let n=0;n<=h.seq;n++){
    need(existsSync(file(c,n)),'journal_gap');
    const raw=bytes(file(c,n),512*1024*1024);
    const part=decrypt(k,'image',raw);
    need(part.id===h.id && part.seq===n && part.previous===previous &&
      (!n || part.at>=image.at),'journal_gap');
    previous=sha(raw);
    if(!n)baseTime=part.at;
    image={...part,tables:{...image?.tables,...part.tables}};
  }
  need(previous===h.last && image.at===h.at && image.sealed===(h.status!=='writing') &&
    image.at<=Date.now()+60000,'authority_mismatch');
  return {image,baseTime,h};
}
export function verifiedBackupTime(c){return checkChain(c,key(c)).baseTime}
export async function locked(c,fn){
  const lock=c.authority+'.lock';
  const k=key(c);
  mkdirSync(lock,{mode:0o700});
  try{
    return await fn({
      read:()=>checkChain(c,k),
      consume:h=>{
        need(h.status==='sealed' && same(h,head(c,k)),'unconfirmed_head');
        save(c.authority,encrypt(k,'head',{...h,status:'consumed'}),true);
      },k
    });
  }finally{rmdirSync(lock)}
}

export async function schema(db){
  const ledger=(await db.query('SELECT version,checksum FROM psina.schema_migrations ORDER BY version')).rows;
  need(ledger.length>=34 && ledger.every((x,i)=>x.version===i+1),'unknown_schema');
  return ledger;
}
export async function structure(db){
  const {rows}=await db.query(`SELECT c.relname AS name,c.relkind AS kind,
    coalesce(array_agg(a.attname::text ORDER BY a.attnum) FILTER(WHERE a.attgenerated=''),'{}') AS columns
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    LEFT JOIN pg_attribute a ON c.oid=a.attrelid AND a.attnum>0 AND NOT a.attisdropped
    WHERE n.nspname='psina' AND c.relkind IN ('r','S') AND c.relname<>'schema_migrations'
    GROUP BY c.relname,c.relkind ORDER BY c.relname COLLATE "C"`);
  for(const item of rows)for(const id of [item.name,...item.columns])need(/^[a-z_][a-z0-9_]*$/.test(id),'unknown_object');
  return rows;
}
export async function tableData(db,objects){
  // Keep the text untouched in JS: jsonb numeric values, bytea, arrays and
  // microsecond timestamps must survive the round trip without JS coercion.
  const data={};
  for(const {name,kind} of objects){
    const select=kind==='S'?'SELECT last_value,is_called FROM psina."'+name+'"':'SELECT * FROM psina."'+name+'"';
    data[name]=(await db.query(`SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text COLLATE "C"),'[]')::text AS data
      FROM (`+select+') t')).rows[0].data;
  }
  return data;
}
const encode=path=>bytes(path).toString('base64');
export const runtimeFields=['certificate_file','private_key_file','ca_file','factor_key_file','adapter_ca_file'];
export function runtime(config,providers){
  const settings=JSON.parse(bytes(config)),secrets={},signing={},external={};
  need(settings.database.name==='postgres' && settings.factor_key_file,'runtime_profile');
  for(const field of runtimeFields)if(settings[field])secrets[field]=encode(settings[field]);
  if(settings.oidc_key_dir){
    for(const name of readdirSync(settings.oidc_key_dir).sort()){
      need(/^[0-9a-f]{64}\.pk8$/.test(name),'unknown_signing_file');
      signing[name]=encode(join(settings.oidc_key_dir,name));
    }
  }
  for(const {id} of providers){
    need(/^[a-z0-9_-]+$/.test(id) && settings.external_dir,'missing_provider');
    const data=bytes(join(settings.external_dir,id+'.json'));
    const p=JSON.parse(data);
    external[id]={profile:data.toString('base64'),ca:encode(p.ca_file),secret:encode(p.secret_file)};
  }
  // Credentials for the replacement DB must come from its own provisioning.
  return {settings,secrets,signing,external};
}
async function capture(db,c){
  return transaction(db,async()=>{
    const ledger=await schema(db);
    const id=(await db.query('SELECT system_identifier::text AS id FROM pg_control_system()')).rows[0].id;
    const providers=(await db.query('SELECT id FROM psina.external_sources ORDER BY id')).rows;
    const at=Date.now(),files=runtime(c.server,providers);
    need(files.settings.database.port===db.port,'different_server');
    const objects=await structure(db),tables=await tableData(db,objects);
    need(same(files,runtime(c.server,providers)),'changed_runtime');
    return {ledger,source:id,at,files,objects,tables};
  },true);
}
export async function record(db,c,action='backup'){
  const sealed=action==='seal';
  need(['backup','checkpoint','seal'].includes(action),'unknown_operation');
  return locked(c,async({read,k})=>{
    const prior=action==='backup'?null:read();
    if(prior)need(prior.h.status==='writing','already_sealed');
    else need(!existsSync(c.authority) && !readdirSync(c.archive).length,'new_archive_required');
    if(sealed)await fence(db);
    const image=await capture(db,c);
    if(prior){
      need(prior.image.source===image.source && same(prior.image.ledger,image.ledger) &&
        same(prior.image.objects,image.objects) && image.at>=prior.image.at,'different_source');
      for(const name in image.tables)if(image.tables[name]===prior.image.tables[name])delete image.tables[name];
    }
    const id=prior?.h.id??randomUUID(),seq=prior?prior.h.seq+1:0;
    const raw=encrypt(k,'image',{id,seq,previous:prior?.h.last??null,sealed,...image});
    need(raw.length<=512*1024*1024 && seq<=10000,'archive_limit');
    save(file(c,seq),raw);
    const h={id,seq,at:image.at,last:sha(raw),status:sealed?'sealed':'writing'};
    save(c.authority,encrypt(k,'head',h),!!prior);
    need(read().h.last===h.last,'write_failed');
    return {at:h.at,seq,sealed};
  });
}
await command(import.meta.url,{
  backup:record,checkpoint:(db,c)=>record(db,c,'checkpoint'),seal:(db,c)=>record(db,c,'seal'),
  verify:(_,c)=>({backupAt:verifiedBackupTime(c)})
});
