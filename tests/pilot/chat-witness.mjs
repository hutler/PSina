// One read-only decision per process on the same disposable host as the test.
// Neither the requested account nor credentials cross this process boundary.
import {createHash} from 'node:crypto';
import {lstatSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';

const hash=raw=>createHash('sha256').update(raw).digest('hex');
function confirmed(path,digest){
  if(!process.permission || process.permission.has('fs.write',path) ||
      process.permission.has('child') || process.permission.has('worker'))throw Error();
  const file=lstatSync(path);
  if(!file.isFile() || file.size===0 || file.nlink!==1)throw Error();
  const db=new DatabaseSync(path,{readOnly:true});
  try{
    db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN');
    if(db.prepare('PRAGMA application_id').get().application_id!==0x50534d31 ||
        db.prepare('PRAGMA quick_check').get().quick_check!=='ok')throw Error();
    const {binding}=db.prepare('SELECT binding FROM matrix_scope WHERE singleton=1').get();
    // The operator may have older jobs. Only a still-linked, confirmed
    // withdrawal with exactly one confirmation in the audit log is current.
    const orders=db.prepare(`SELECT r.id,r.mxid,r.reason,r.samples,r.checked
      FROM matrix_revoke r JOIN matrix_link l ON l.mxid=r.mxid AND l.job=r.id
      WHERE l.unlinked=0 AND l.unlocked=0 AND r.reason='access_removed'
        AND r.confirmed>=r.started AND r.checked>0
        AND (SELECT count(*) FROM matrix_log WHERE id=r.id AND step='confirmed')=1`);
    let matches=0;
    for(const row of orders.iterate()){
      const {id,mxid,reason,samples,checked}=row;
      if(hash(JSON.stringify([binding,id,mxid,reason,samples,checked]))===digest)matches++;
    }
    return matches===1;
  }finally{db.close();}
}

try{
  let input='';
  for await(const data of process.stdin){
    input+=data;
    if(input.length>128)throw Error();
  }
  if(!/^[a-f0-9-]{36} [a-f0-9]{64}$/.test(input))throw Error();
  const [nonce,digest]=input.split(' ');
  const allowed=confirmed(process.argv[2],digest);
  process.stdout.write((allowed?'confirmed ':'denied ')+nonce);
  if(!allowed)process.exitCode=2;
}catch{process.exitCode=1;}
