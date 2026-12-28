// Callers create a disposable lab cluster. Never target a supplied database.
import {argon2Sync,createCipheriv,createHash,generateKeyPairSync,randomBytes,X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {check,scale,sha} from './common.mjs';

export async function census(db,withFiles=false){
  const result=await db.query(withFiles?`SELECT
    (SELECT count(*)::int FROM psina.local_accounts a JOIN psina.principals p ON p.id=a.principal_id
      WHERE p.studio_id='load') AS people,
    (SELECT count(*)::int FROM psina.executors WHERE studio_id='load' AND kind='agent' AND active) AS agents,
    (SELECT count(*)::int FROM psina.executors WHERE studio_id='load' AND kind='service' AND active) AS services,
    (SELECT count(*)::int FROM psina.projects WHERE studio_id='load' AND status='active') AS projects,
    (SELECT count(*)::int FROM psina.access_grants g JOIN psina.access_requests a ON a.id=g.request_id
      WHERE a.installation_id='load' AND g.revoked_at IS NULL) AS grants`:`SELECT
    (SELECT count(*)::int FROM psina.local_accounts) AS people,
    (SELECT count(*)::int FROM psina.executors WHERE kind='agent' AND active) AS agents,
    (SELECT count(*)::int FROM psina.executors WHERE kind='service' AND active) AS services,
    (SELECT count(*)::int FROM psina.projects WHERE status='active') AS projects,
    (SELECT count(*)::int FROM psina.access_grants WHERE revoked_at IS NULL) AS grants`);
  const counts=result.rows[0];
  check(Object.entries(scale).every(([k,n])=>counts[k]===n),'wrong_fixture_size');
  return counts;
}
export async function seed(db,factorKey,clientCert,withFiles=false){
  const password=randomBytes(32).toString('base64url'),salt=randomBytes(16);
  // One random password/hash per disposable lab, 1,000 different TOTP seeds.
  const hash=argon2Sync('argon2id',{message:password,nonce:salt,memory:65536,passes:3,parallelism:1,tagLength:32});
  const b64=value=>value.toString('base64').replace(/=+$/,'');
  const phc='$argon2id$v=19$m=65536,t=3,p=1$'+b64(salt)+'$'+b64(hash);
  const seeds=[],sealed=[];
  for(let i=0;i<scale.people;i++){
    const nonce=randomBytes(12),secret=randomBytes(20);
    const cipher=createCipheriv('aes-256-gcm',factorKey,nonce);
    cipher.setAAD(Buffer.from('person'+i));
    sealed.push(Buffer.concat([cipher.update(secret),cipher.final(),cipher.getAuthTag(),nonce]).toString('hex'));
    seeds.push(secret.toString('base64'));
  }
  const clientSecret=randomBytes(32).toString('base64url'),clientId=randomBytes(32).toString('base64url');
  const redirectUri='https://load.invalid/callback';
  const sql=(q,args)=>db.query(q,args);
  await sql('BEGIN');
  try{
    const keys=Array.from({length:scale.agents+scale.services},()=>generateKeyPairSync('ed25519')
      .publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex'));
    await sql('CREATE TEMP TABLE fixture_keys (id text, public_key text) ON COMMIT DROP');
    await sql("INSERT INTO fixture_keys SELECT 'executor'||(i-1),k FROM unnest($1::text[]) WITH ORDINALITY AS k(k,i)",[keys]);
    await sql(readFileSync(new URL('./fixture.sql',import.meta.url),'utf8'));
    await sql("INSERT INTO psina.local_accounts SELECT id,id,$1 FROM psina.principals WHERE kind='human' AND studio_id='load'",[phc]);
    await sql(`INSERT INTO psina.factors(principal_id,sealed,last_step)
      SELECT 'person'||(i-1),decode(item,'hex'),0 FROM unnest($1::text[]) WITH ORDINALITY AS s(item,i)`,[sealed]);
    await sql(`INSERT INTO psina.oidc_clients(client_id,kind,redirect_uri,secret_hash)
      VALUES ($1,'web',$2,$3)`,[clientId,redirectUri,createHash('sha256').update(clientSecret).digest()]);
    await sql(`INSERT INTO psina.adapter_registry(installation_id,fingerprint,contract_version,capability_version,registered_by)
      VALUES ('load',$1,1,1,'person999')`,[sha(new X509Certificate(clientCert).raw)]);
    await sql("UPDATE psina.adapter_streams SET client_id=$1,mode='managed' WHERE installation_id='load'",[clientId]);
    await census(db,withFiles);
    await sql('COMMIT');
  }catch(e){await sql('ROLLBACK');throw e}
  return {password,seeds,clientId,clientSecret,redirectUri};
}
