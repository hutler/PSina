// Trusted editor functions are local only. Never accept a person or a policy
// decision from a browser. Each instance has its own durable service database.
import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {createOutbox,createCards,validateBinding,listenSource} from '../src/index.mjs';
import {negotiate} from '../contract/verify.mjs';

export function createWiki({installation,project,studio='tide',check,database=':memory:'}){
  const binding=validateBinding({installation,project,studio,source:'wiki'});
  const cards=createCards({check,template:'recent-items'});
  const db=new DatabaseSync(database);
  db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS wiki_scope (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS articles(id TEXT PRIMARY KEY, title TEXT, version INTEGER NOT NULL, event TEXT NOT NULL, position INTEGER NOT NULL) STRICT');
  db.prepare('INSERT OR IGNORE INTO wiki_scope VALUES(1,?)').run(JSON.stringify(binding));
  if(db.prepare('SELECT scope FROM wiki_scope').get().scope!==JSON.stringify(binding)){
    db.close();throw Error('wrong_installation');
  }
  const outbox=createOutbox(db);
  const find=db.prepare('SELECT * FROM articles WHERE id=?');
  const recent=db.prepare('SELECT * FROM articles WHERE title IS NOT NULL ORDER BY position DESC LIMIT 100');
  const item=row=>({id:row.id,title:row.title});
  function change(id,title){
    const row=find.get(id);
    if(title===null && !row?.title)throw Error('unknown_article');
    const version=(row?.version??0)+1;
    const event={schema_major:1,event_id:randomUUID(),installation_id:installation,project_id:project,
      stream_id:'articles',sequence:outbox.status(binding).sequence+1,object_type:'article',
      object_id:id,object_version:version,kind:title===null?'article.deleted':'article.updated',
      occurred_at:new Date().toISOString()};
    outbox.commit(binding,[event],()=>{
      db.prepare('INSERT OR REPLACE INTO articles VALUES(?,?,?,?,?)').run(id,title,version,event.event_id,event.sequence);
    });
    return event;
  }
  function put(input){
    if(!input || Object.getPrototypeOf(input)!==Object.prototype || Reflect.ownKeys(input).length!==2 ||
      !['id','title'].every(k=>Object.hasOwn(Object.getOwnPropertyDescriptor(input,k)??{},'value')))
      throw Error('invalid_article');
    const {id,title}=input;
    if(typeof title!=='string' || !title.trim() || title.length>160 || !title.isWellFormed() ||
      /[<>\p{Cc}\p{Cf}\u2028\u2029]/u.test(title))throw Error('invalid_title');
    return change(id,title);
  }
  async function list(person){
    const rows=recent.all(),visible=await cards.list(person,rows.map(item));
    return visible.filter(v=>find.get(v.id)?.event===rows.find(row=>row.id===v.id).event);
  }
  async function open(person,id){
    const row=find.get(id);
    if(!row?.title)return null;
    const result=await cards.open(person,item(row));
    return row.event===find.get(id)?.event?result:null;
  }
  const product={
    async resolve({person,events,operation,signal}){
      const ids=[];
      for(const event of events){
        if(signal.aborted)return [];
        const row=find.get(event.object_id);
        if(!row?.title || row.event!==event.event_id || row.version!==event.object_version)continue;
        const granted=operation==='read'?(await cards.list(person,[item(row)])).length:
          operation==='open' && await open(person,row.id);
        if(granted && row.event===find.get(row.id)?.event)ids.push(event.event_id);
      }
      return ids;
    },
    async view(){return null;}
  };
  return Object.freeze({put,remove:id=>change(id,null),open,list,binding,
    listen({protocol,...options}){
      if(!negotiate('1.1.0',protocol,['login','managed','events','widget']).wikiEvents)throw Error('profile');
      return listenSource({...options,feed:{binding,relay:async()=>0},product,outbox});
    },
    close:()=>db.close()});
}
