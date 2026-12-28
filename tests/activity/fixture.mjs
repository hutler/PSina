import {DatabaseSync} from 'node:sqlite';
import {createJournal} from '../../activity/journal.mjs';
import {createPortal} from '../../activity/portal.mjs';
import {types} from '../../activity/contract.mjs';

export function fixture({bindings,grants}){
  const db=new DatabaseSync(':memory:'),journal=createJournal(db);
  const sources=bindings.map(binding=>{
    const owners=new Map(),versions=new Map();
    let seq=0;
    function write(id,person,time,verb){
      const type=types[binding.source];
      const version=(versions.get(id)??0)+1;
      versions.set(id,version);
      const event={schema_major:1,project_id:binding.project,installation_id:binding.installation,
        event_id:'e-'+(++seq),stream_id:'s1',sequence:seq,object_type:type,object_id:id,
        object_version:version,kind:type+'.'+verb,occurred_at:time??new Date().toISOString()};
      journal.accept(binding,[event]);
      if(person)owners.set(id,person);else owners.delete(id);
    }
    return {binding,write,offline:false,
      async resolve({person,events}){
        if(this.offline)throw Error('offline');
        return events.filter(e=>owners.get(e.object_id)===person).map(e=>e.event_id);
      },
      path(e){return (binding.source==='files'?'/shares/':'/activity/')+e.object_id;}
    };
  });
  const source=id=>sources.find(p=>p.binding.installation===id);
  const grant=({installation,id,person,time})=>source(installation).write(id,person,time,'created');
  grants.forEach(grant);
  return {activity:{...createPortal({journal,sources}),studio:bindings[0].studio},grant,
    revoke(installation,id){source(installation).write(id,null,null,'revoked');},
    offline(installation,flag){source(installation).offline=flag;},close(){db.close();}};
}
