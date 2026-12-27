export function requireThat(ok,code='denied') {
  if(!ok)throw Error(code);
}
export const uuid=s=>typeof s==='string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s);
const iso=ms=>new Date(Number(ms)).toISOString();
const active=(r,epoch,now)=>r.revoked_at===null && String(r.epoch)===String(epoch) &&
  Number(r.expires_at)>now && Number(r.version_end)>now && r.status==='ready' && !r.withdrawn;
const projection=`SELECT s.*,v.status,v.name,v.media_type,v.size,v.sha256,v.expires_at AS version_end,
    EXISTS(SELECT FROM files.withdrawals w WHERE w.share_id=s.id) AS withdrawn
  FROM files.shares s JOIN files.versions v ON s.version_id=v.id AND s.project=v.project AND s.owner=v.owner`;
const metadata=r=>({id:r.id,file:r.version_id,name:r.name,size:Number(r.size),
  owner:r.owner,expires:iso(r.expires_at),state:'active'});

export function transfers({store,project,now=Date.now,hours=[1,24,168]}) {
  requireThat(Array.isArray(hours)&&hours.includes(24)&&hours.every(h=>[1,24,168].includes(h)),'configuration');
  const view=(r,epoch)=>({id:r.id,expires:iso(r.expires_at),state:
    active(r,epoch,now())?'active':r.revoked_at!==null&&Number(r.revoked_at)<Number(r.expires_at)?'revoked':'expired'});
  // Commit expiration independently of the refused read. A clock correction
  // or replay of the original creation request must not revive this ID.
  async function expire(actor){
    await store.tx(client=>client.query(`UPDATE files.shares SET revoked_at=expires_at
      WHERE project=$1 AND (owner=$2 OR recipient=$2) AND revoked_at IS NULL AND expires_at<=$3`,
      [project,actor,now()]));
  }

  async function create({actor,check},body,key) {
    const {file,recipient,hours:duration=24}=body;
    requireThat(Object.keys(body).every(k=>['file','recipient','hours'].includes(k)) &&
      uuid(file) && typeof recipient==='string' && hours.includes(duration),'invalid_request');
    await expire(actor);
    return store.tx(async (client,epoch)=>{
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,19))',[actor+':'+key]);
      const {rows:[v]}=await client.query(`SELECT expires_at FROM files.versions
        WHERE id=$1 AND owner=$2 AND project=$3 AND status='ready' FOR SHARE`,[file,actor,project]);
      requireThat(v && Number(v.expires_at)>now());
      const decision=await check('share.create',actor,recipient);
      const {rows:[old]}=await client.query(projection+
        ' WHERE s.owner=$1 AND s.idempotency_key=$2 FOR SHARE OF s',[actor,key]);
      if(old) {
        requireThat(old.version_id===file && old.recipient===recipient &&
          old.project===project && old.hours===duration,'conflict');
        requireThat(old.generation===decision.generation && String(old.epoch)===String(epoch));
        return view(old,epoch);
      }
      const start=now(),end=Math.min(start+duration*3600000,Number(v.expires_at),decision.expiresAt);
      requireThat(end>start);
      const {rows:[row]}=await client.query(`INSERT INTO files.shares
        (version_id,owner,recipient,project,generation,epoch,created_at,expires_at,policy_version,idempotency_key,hours)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
        [file,actor,recipient,project,decision.generation,epoch,start,end,store.policy.version,key,duration]);
      return {id:row.id,state:'active',expires:iso(end)};
    });
  }

  async function revoke({actor,check},id) {
    await check('share.revoke',actor);
    return store.tx(async client=>{
      const {rows:[row]}=await client.query(`SELECT revoked_at FROM files.shares
        WHERE id=$1 AND owner=$2 AND project=$3 FOR UPDATE`,[id,actor,project]);
      requireThat(row);
      if(row.revoked_at===null)
        await client.query('UPDATE files.shares SET revoked_at=$2 WHERE id=$1',[id,now()]);
      return {id,state:'revoked'};
    });
  }

  // Read once to identify both principals. Re-read under the restore fence
  // *after* the remote decision so a concurrent withdrawal wins.
  async function authorize({actor,check},id) {
    const start=performance.now();
    const lookup=async()=>{
      const row=await store.tx(async (client,epoch)=>{
        const {rows:[r]}=await client.query(projection+
          ' WHERE s.id=$1 AND s.recipient=$2 AND s.project=$3',[id,actor,project]);
        if(r && r.revoked_at===null && Number(r.expires_at)<=now()){
          await client.query('UPDATE files.shares SET revoked_at=expires_at WHERE id=$1 AND revoked_at IS NULL',[id]);
          return null;
        }
        return r && active(r,epoch,now())?r:null;
      });
      requireThat(row);
      return row;
    };
    const first=await lookup();
    const decision=await check('file.read',first.owner,actor);
    const r=await lookup();
    requireThat(first.version_id===r.version_id && first.owner===r.owner &&
      decision.generation===r.generation && decision.expiresAt>now() &&
      performance.now()-start<5000);
    return r;
  }

  async function dashboard(session,people) {
    const {actor,check}=session;
    const person=await check('session');
    await expire(actor);
    async function visible(fn,empty) {
      try{return await fn();}
      catch(error){if(error.message==='denied')return empty;throw error;}
    }
    const canUpload=await visible(()=>check('file.upload',actor),false);
    const recipients=await visible(people,[]);
    const rows=await store.tx(async (client,epoch)=>{
      const files=canUpload?(await client.query(`SELECT id,name,size,media_type AS type,status AS state
        FROM files.versions WHERE owner=$1 AND project=$2 AND expires_at>$3
        AND status NOT IN ('receiving','deleted') ORDER BY created_at DESC`,[actor,project,now()])).rows:[];
      const {rows}=await client.query(projection+` WHERE s.project=$1 AND
        (s.owner=$2 OR (s.recipient=$2 AND s.revoked_at IS NULL AND s.expires_at>$3))
        ORDER BY s.created_at DESC`,[project,actor,now()]);
      return {files,rows,epoch};
    });
    const sent=[],received=[];
    // Validate each distinct pair once for this response only.
    const pairs=new Map();
    for(const row of rows.rows){
      const outbound=row.owner===actor;
      if(!outbound && !active(row,rows.epoch,now()))continue;
      const key=outbound?'to:'+row.recipient:'from:'+row.owner;
      if(!pairs.has(key))pairs.set(key,await visible(()=>
        check(outbound?'share.create':'file.read',row.owner,row.recipient),null));
      const decision=pairs.get(key);
      if(!decision || decision.generation!==row.generation)continue;
      if(outbound)sent.push({...view(row,rows.epoch),file:row.version_id,name:row.name,recipient:row.recipient});
      else received.push(metadata(row));
    }
    // Never return an inbox snapshot invalidated during online checks.
    const live=await store.tx(async (client,epoch)=>{
      requireThat(epoch===rows.epoch);
      const {rows:items}=await client.query(projection+
        ' WHERE s.recipient=$1 AND s.project=$2 AND s.id=ANY($3::uuid[])',
        [actor,project,received.map(r=>r.id)]);
      return new Set(items.filter(r=>active(r,epoch,now())).map(r=>r.id));
    });
    return {project,linked:person.linked,canUpload:!!canUpload,person:{id:actor,name:person.name},recipients,
      files:rows.files.map(f=>({...f,size:Number(f.size)})),sent,received:received.filter(r=>live.has(r.id))};
  }
  return {create,revoke,authorize,dashboard,metadata};
}
