// Run as the local operator. Write a failure marker first so that an
// interrupted attempt cannot be mistaken for a successful rotation.
import {spawnSync} from 'node:child_process';
import {X509Certificate} from 'node:crypto';
import {bytes,command,requireState as need,save,sha} from './operator.mjs';

async function attempt(c,kind,fn){
  const status=c.rotation+'.'+kind;
  const mark=ok=>save(status,JSON.stringify({ok,at:Date.now()}),true);
  mark(false);
  const result=await fn();
  mark(true);
  return result;
}

function run(c,args){
  const result=spawnSync(c.binary,args,{encoding:'utf8',timeout:30000,windowsHide:true});
  need(result.status===0,'rotation_rejected');
  return result.stdout;
}

export function tls(_,c){
  return attempt(c,'tls',()=>{
    const s=JSON.parse(bytes(c.server));
    need(sha(new X509Certificate(bytes(s.certificate_file)).raw)===c.expected,'stale_certificate');
    const fingerprint=sha(new X509Certificate(bytes(c.certificate)).raw);
    need(fingerprint!==c.expected,'unchanged_certificate');
    run(c,['check-tls',s.server_name,c.certificate,c.privateKey,s.ca_file]);
    save(c.server,JSON.stringify({...s,certificate_file:c.certificate,private_key_file:c.privateKey}),true);
    return {fingerprint,restartRequired:true};
  });
}

export function adapter(db,c){
  return attempt(c,'adapter',async()=>{
    const s=JSON.parse(bytes(c.server)),ca=new X509Certificate(bytes(s.adapter_ca_file));
    const cert=new X509Certificate(bytes(c.certificate));
    need(!cert.ca && cert.checkIssued(ca) && cert.verify(ca.publicKey) &&
      cert.keyUsage?.includes('1.3.6.1.5.5.7.3.2') &&
      [cert,ca].every(x=>x.validFromDate.getTime()<=Date.now() && x.validToDate.getTime()>Date.now()),
      'invalid_peer_certificate');
    const fingerprint=sha(cert.raw);
    await db.query('SELECT psina.rotate_adapter($1,$2,$3)',[c.installation,c.expected,fingerprint]);
    return {fingerprint};
  });
}

export function signing(_,c){
  return attempt(c,'signing',()=>{
    const s=JSON.parse(bytes(c.server));
    need(['stage','activate','revoke'].includes(c.action),'unknown_key_operation');
    const args=c.action==='stage'?[]:[c.kid];
    return JSON.parse(run(c,['oidc-key',c.migration,s.oidc_key_dir,c.action,...args]));
  });
}
await command(import.meta.url,{adapter,tls,signing});
