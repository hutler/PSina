// Operator migration on the product database, not on the feed database.
// No UDFs: the original executables write through their own connections.
import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { validateBinding } from '../contract.mjs';
import { feed, requireState, retention } from './source.mjs';

const tables=`
  CREATE TABLE IF NOT EXISTS activity_stream(
    local_project TEXT PRIMARY KEY, stream TEXT NOT NULL UNIQUE,
    binding TEXT NOT NULL UNIQUE, seq INTEGER NOT NULL DEFAULT 0
  ) STRICT;
  CREATE TABLE IF NOT EXISTS activity_event(
    stream TEXT NOT NULL REFERENCES activity_stream(stream),
    seq INTEGER NOT NULL, eid TEXT NOT NULL UNIQUE, oid TEXT NOT NULL,
    ref TEXT NOT NULL, native TEXT, verb TEXT NOT NULL, ms INTEGER NOT NULL,
    PRIMARY KEY(stream,seq)
  ) STRICT;
  CREATE INDEX IF NOT EXISTS activity_latest ON activity_event(stream,ref,seq);
`;

// Keys, paths and local IDs belong to the product. Only the opaque oid
// and eid go through the relay. The counter rolls back with the writer.
function capture(name,when,table,project,ref,verb,condition='1',native='NULL'){
  return `CREATE TRIGGER IF NOT EXISTS activity_`+name+` AFTER `+when+` ON `+table+`
    WHEN (`+condition+`)
    BEGIN
      UPDATE activity_stream SET seq=seq+1 WHERE local_project=`+project+`;
      INSERT INTO activity_event(stream,seq,eid,oid,ref,native,verb,ms)
      SELECT s.stream,s.seq,lower(hex(randomblob(16))),
        coalesce((SELECT e.oid FROM activity_event e WHERE e.stream=s.stream
                  AND e.ref=`+ref+` ORDER BY e.seq DESC LIMIT 1),lower(hex(randomblob(16)))),
        `+ref+`,`+native+`,`+verb+`,CAST(strftime('%s','now') AS INTEGER)*1000+
          CAST(substr(strftime('%f','now'),4,3) AS INTEGER)
      FROM activity_stream s WHERE s.local_project=`+project+`;
    END;`;
}

const depot='(SELECT name FROM depot WHERE id=NEW.depot_id)';
const route=`(SELECT m.scope FROM activity_routes m JOIN revision r
    ON r.depot_id=NEW.depot_id AND r.num=NEW.rev
    JOIN branch b ON b.id=r.branch_id AND b.depot_id=r.depot_id
    WHERE m.depot=`+depot+` AND m.branch=b.name AND m.rev=NEW.rev AND m.path=NEW.path)`;
const assigned="NEW.archived=0 AND json_extract(NEW.fields,'$.assignee_id') IS NOT NULL";
const hooks={
  potask:[
    capture('task_new','INSERT','tasks','NEW.project','NEW.id',"'created'",assigned),
    capture('task_changed','UPDATE','tasks','NEW.project','NEW.id',
      "CASE WHEN "+assigned+" THEN 'updated' ELSE 'revoked' END",
      "NEW.revision<>OLD.revision OR NEW.fields<>OLD.fields OR NEW.archived<>OLD.archived OR NEW.project<>OLD.project"),
    capture('task_moved','UPDATE','tasks','OLD.project','OLD.id',"'deleted'",'OLD.project<>NEW.project'),
    capture('task_deleted','DELETE','tasks','OLD.project','OLD.id',"'deleted'")
  ],
  lode:[
    `CREATE TABLE IF NOT EXISTS activity_routes(
      depot TEXT, branch TEXT, rev INTEGER, path TEXT, scope TEXT NOT NULL,
      PRIMARY KEY(depot,branch,rev,path), UNIQUE(depot,scope)
    ) STRICT;`,
    capture('revision_new','INSERT','rev_change',depot,route,"'created'",
      "NEW.action IN ('A','M') AND "+route+' IS NOT NULL')
  ],
  smelter:[
    capture('channel_new','INSERT','channel_events','NEW.project','NEW.channel',
      "CASE WHEN NEW.action='clear' THEN 'revoked' ELSE 'updated' END",
      "NEW.channel IN ('qa','release-candidate')",'NEW.id')
  ],
  shnir:[
    // Exactly the aggregate served by Shnir. No payload, issue, title or
    // attachment reference is needed, even inside the product outbox.
    capture('summary_new','INSERT','events','NEW.project',"'summary'","'updated'",'NEW.issue IS NOT NULL'),
    capture('summary_changed','UPDATE OF issue','events','NEW.project',"'summary'","'updated'",
      'OLD.issue IS NOT NEW.issue'),
    capture('summary_deleted','DELETE','events','OLD.project',"'summary'","'updated'",'OLD.issue IS NOT NULL'),
    capture('summary_group','UPDATE OF severity','issues','NEW.project',"'summary'","'updated'",
      'OLD.severity IS NOT NEW.severity')
  ]
};

export function installSQLite(db,binding,{localProject=binding.project,objects=new Map()}={}){
  binding=validateBinding(binding);
  const {source}=binding;
  requireState(Object.hasOwn(hooks,source) && typeof localProject==='string' && localProject.length>0);
  const identity=JSON.stringify([binding.studio,binding.installation,binding.project,source]);
  db.exec('BEGIN IMMEDIATE');
  try{
    db.exec(tables);
    for(const row of db.prepare('SELECT binding FROM activity_stream').all()){
      const [studio,installation,,kind]=JSON.parse(row.binding);
      requireState(studio===binding.studio && installation===binding.installation && kind===source);
    }
    const added=db.prepare('INSERT OR IGNORE INTO activity_stream VALUES(?,?,?,0)')
      .run(localProject,randomUUID(),identity).changes;
    const stream=db.prepare('SELECT stream FROM activity_stream WHERE binding=? AND local_project=?')
      .get(identity,localProject)?.stream;
    requireState(stream);
    for(const sql of hooks[source])db.exec(sql);
    // Smelter can already have an assigned QA channel before its managed
    // adapter starts. Capture only the current heads in this locked cut.
    if(source==='smelter' && added){
      db.prepare(`INSERT INTO activity_event(stream,seq,eid,oid,ref,native,verb,ms)
        SELECT ?,row_number() OVER(ORDER BY e.seq),lower(hex(randomblob(16))),
          lower(hex(randomblob(16))),e.channel,e.id,'created',e.created_at
        FROM channel_heads h JOIN channel_events e ON h.id=e.id AND h.project=e.project AND h.channel=e.channel
        WHERE h.project=? AND h.channel IN ('qa','release-candidate')`).run(stream,localProject);
      db.prepare('UPDATE activity_stream SET seq=(SELECT count(*) FROM activity_event WHERE stream=?) WHERE stream=?')
        .run(stream,stream);
    }
    if(source==='lode'){
      const insert=db.prepare('INSERT OR IGNORE INTO activity_routes VALUES(?,?,?,?,?)');
      const expected=[];
      for(const [scope,{depot,branch,revision,path}] of objects){
        requireState(depot===localProject && Number.isSafeInteger(revision) && revision>0);
        insert.run(depot,branch,revision,path,scope);
        expected.push({scope,branch,rev:revision,path});
      }
      const actual=db.prepare('SELECT scope,branch,rev,path FROM activity_routes WHERE depot=?')
        .all(localProject).map(r=>({...r}));
      const sorted=a=>a.sort((x,y)=>x.scope<y.scope?-1:x.scope>y.scope?1:0);
      requireState(isDeepStrictEqual(sorted(actual),sorted(expected)));
    }
    db.exec('COMMIT');
  }catch(error){db.exec('ROLLBACK');throw error;}
  return sqliteFeed(db,binding,localProject);
}

export function sqliteFeed(db,binding,localProject=binding.project){
  const {studio,installation,project,source}=binding;
  const key=JSON.stringify([studio,installation,project,source]);
  const {stream}=db.prepare('SELECT stream FROM activity_stream WHERE binding=? AND local_project=?').get(key,localProject);
  const read=db.prepare('SELECT * FROM activity_event WHERE stream=? AND seq>? ORDER BY seq LIMIT 100');
  const columns=source==='lode'?'e.*,r.depot,r.branch,r.path,r.rev':'e.*';
  const routes=source==='lode'?` JOIN activity_stream s ON s.stream=e.stream
    JOIN activity_routes r ON r.depot=s.local_project AND r.scope=e.ref`:'';
  const latest=db.prepare('SELECT '+columns+' FROM activity_event e'+routes+` WHERE e.stream=? AND e.seq=?
    AND NOT EXISTS(SELECT 1 FROM activity_event n WHERE n.stream=e.stream AND n.ref=e.ref AND n.seq>e.seq)`);
  const position=db.prepare('SELECT seq FROM activity_stream WHERE stream=?');
  return feed(binding,stream,localProject,n=>read.all(stream,n),n=>latest.get(stream,n),
    ()=>position.get(stream).seq);
}

// Operator only. Delete a contiguous expired prefix behind the sender's
// durable position. Keep the stream counter even after its final row expires.
export function pruneSQLite(owner,binding,sender){
  const state=sender.status(validateBinding(binding));
  if(!state.stream)return 0;
  const key=JSON.stringify([binding.studio,binding.installation,binding.project,binding.source]);
  const row=owner.prepare('SELECT stream,seq FROM activity_stream WHERE binding=?').get(key);
  requireState(row?.stream===state.stream && row.seq>=state.sequence);
  return owner.prepare(`DELETE FROM activity_event WHERE stream=? AND seq<=?
    AND seq<coalesce((SELECT min(seq) FROM activity_event WHERE stream=? AND ms>?),?)`)
    .run(state.stream,state.sequence,state.stream,Date.now()-retention,state.sequence+1).changes;
}
