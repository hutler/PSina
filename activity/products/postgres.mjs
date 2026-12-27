import { isDeepStrictEqual } from 'node:util';
import { validateBinding } from '../contract.mjs';
import { feed, requireState, retention } from './source.mjs';

// Use a transactional counter instead of nextval. Concurrent commits on
// one stream serialize on its row and a rollback consumes no position.
const ddl=`
  CREATE SCHEMA IF NOT EXISTS product_activity;
  REVOKE ALL ON SCHEMA product_activity FROM PUBLIC;
  CREATE TABLE IF NOT EXISTS product_activity.streams(
    local_project text PRIMARY KEY, stream uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    binding text NOT NULL UNIQUE, seq bigint NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS product_activity.events(
    stream uuid NOT NULL REFERENCES product_activity.streams(stream), seq bigint NOT NULL,
    eid uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(), oid uuid NOT NULL,
    ref text NOT NULL, verb text NOT NULL,
    ms bigint NOT NULL DEFAULT floor(extract(epoch from clock_timestamp())*1000),
    PRIMARY KEY(stream,seq)
  );
  CREATE INDEX IF NOT EXISTS activity_latest ON product_activity.events(stream,ref,seq);
`;
const hooks={
  files:`
    CREATE OR REPLACE FUNCTION product_activity.capture_share() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
    DECLARE s product_activity.streams;
    BEGIN
      IF TG_OP='INSERT' AND NOT (SELECT verified FROM files.control) THEN RETURN NEW; END IF;
      UPDATE product_activity.streams SET seq=seq+1 WHERE local_project=NEW.project RETURNING * INTO s;
      IF FOUND THEN
        INSERT INTO product_activity.events(stream,seq,oid,ref,verb)
          VALUES(s.stream,s.seq,NEW.id,NEW.id::text,
                 CASE WHEN NEW.revoked_at IS NULL THEN 'created' ELSE 'revoked' END);
      END IF;
      RETURN NEW;
    END $$;
    REVOKE ALL ON FUNCTION product_activity.capture_share() FROM PUBLIC;
    CREATE OR REPLACE TRIGGER activity_share AFTER INSERT OR UPDATE OF revoked_at ON files.shares
      FOR EACH ROW EXECUTE FUNCTION product_activity.capture_share();
    GRANT USAGE ON SCHEMA product_activity TO files_app;
    GRANT SELECT ON product_activity.streams,product_activity.events TO files_app;
  `,
  lode:`
    CREATE TABLE IF NOT EXISTS product_activity.routes(
      depot text, branch text, rev bigint, path text, scope text NOT NULL,
      PRIMARY KEY(depot,branch,rev,path), UNIQUE(depot,scope)
    );
    CREATE OR REPLACE FUNCTION product_activity.capture_revision() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
    DECLARE s product_activity.streams; target record;
    BEGIN
      SELECT m.scope,m.depot INTO target FROM product_activity.routes m
        JOIN public.depot d ON d.id=NEW.depot_id AND d.name=m.depot
        JOIN public.revision r ON r.depot_id=d.id AND r.num=NEW.rev
        JOIN public.branch b ON b.id=r.branch_id AND b.depot_id=d.id AND b.name=m.branch
        WHERE m.rev=NEW.rev AND m.path=NEW.path;
      IF NOT FOUND THEN RETURN NEW; END IF;
      UPDATE product_activity.streams SET seq=seq+1 WHERE local_project=target.depot RETURNING * INTO STRICT s;
      INSERT INTO product_activity.events(stream,seq,oid,ref,verb)
        VALUES(s.stream,s.seq,gen_random_uuid(),target.scope,'created');
      RETURN NEW;
    END $$;
    REVOKE ALL ON FUNCTION product_activity.capture_revision() FROM PUBLIC;
    CREATE OR REPLACE TRIGGER activity_revision AFTER INSERT ON public.rev_change
      FOR EACH ROW WHEN (NEW.action IN ('A','M')) EXECUTE FUNCTION product_activity.capture_revision();
  `
};
const identity=b=>JSON.stringify([b.studio,b.installation,b.project,b.source]);

// admin is one dedicated owner connection, never a pool. Use a separate
// reader at runtime. Nothing in the portal has SQL access to these tables.
export async function installPostgres(admin,binding,{localProject=binding.project,objects=new Map(),schema='public'}={}){
  binding=validateBinding(binding);
  const {source}=binding;
  requireState(Object.hasOwn(hooks,source) && (source!=='files' || localProject===binding.project));
  requireState(typeof schema==='string' && /^[a-z][a-z0-9_]{0,62}$/.test(schema));
  await admin.query('BEGIN');
  try{
    await admin.query(ddl);
    await admin.query(hooks[source].replaceAll('public.','"'+schema+'".'));
    await admin.query('INSERT INTO product_activity.streams(local_project,binding) VALUES($1,$2) ON CONFLICT DO NOTHING',
      [localProject,identity(binding)]);
    const {rows}=await admin.query('SELECT binding,local_project FROM product_activity.streams');
    requireState(rows.some(r=>r.binding===identity(binding) && r.local_project===localProject));
    for(const row of rows){
      const [studio,installation,,kind]=JSON.parse(row.binding);
      requireState(studio===binding.studio && installation===binding.installation && kind===source);
    }
    if(source==='lode'){
      const expected=[];
      for(const [scope,{depot,branch,revision,path}] of objects){
        requireState(depot===localProject && Number.isSafeInteger(revision) && revision>0);
        await admin.query('INSERT INTO product_activity.routes VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING',
          [depot,branch,revision,path,scope]);
        expected.push({scope,branch,rev:String(revision),path});
      }
      const {rows:actual}=await admin.query('SELECT scope,branch,rev,path FROM product_activity.routes WHERE depot=$1',
        [localProject]);
      const sorted=a=>a.sort((x,y)=>x.scope<y.scope?-1:x.scope>y.scope?1:0);
      requireState(isDeepStrictEqual(sorted(actual),sorted(expected)));
    }
    await admin.query('COMMIT');
  }catch(error){await admin.query('ROLLBACK');throw error;}
}

export async function postgresFeed(reader,binding,localProject=binding.project){
  const columns=binding.source==='lode'?'e.*,r.depot,r.branch,r.path,r.rev':'e.*';
  const routes=binding.source==='lode'?` JOIN product_activity.streams s ON s.stream=e.stream
    JOIN product_activity.routes r ON r.depot=s.local_project AND r.scope=e.ref`:'';
  const {rows:[{stream}]}=await reader.query(
    'SELECT stream FROM product_activity.streams WHERE binding=$1 AND local_project=$2',
    [identity(binding),localProject]);
  return feed(binding,stream,localProject,
    async n=>(await reader.query(
      'SELECT * FROM product_activity.events WHERE stream=$1 AND seq>$2 ORDER BY seq LIMIT 100',[stream,n])).rows,
    async n=>(await reader.query('SELECT '+columns+' FROM product_activity.events e'+routes+` WHERE e.stream=$1 AND e.seq=$2
      AND NOT EXISTS(SELECT FROM product_activity.events n WHERE n.stream=e.stream AND n.ref=e.ref AND n.seq>e.seq)`,
      [stream,n])).rows[0],
    async()=>(await reader.query('SELECT seq FROM product_activity.streams WHERE stream=$1',[stream])).rows[0].seq);
}

export async function prunePostgres(owner,binding,sender){
  const state=sender.status(validateBinding(binding));
  if(!state.stream)return 0;
  const {rows:[row]}=await owner.query('SELECT stream,seq FROM product_activity.streams WHERE binding=$1',
    [identity(binding)]);
  requireState(row?.stream===state.stream && Number(row.seq)>=state.sequence);
  return (await owner.query(`DELETE FROM product_activity.events WHERE stream=$1 AND seq<=$2
    AND seq<coalesce((SELECT min(seq) FROM product_activity.events WHERE stream=$1 AND ms>$3),$2::bigint+1)`,
    [state.stream,state.sequence,Date.now()-retention])).rowCount;
}
