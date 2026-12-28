// One bounded request per process. Only opaque digests, positions and phase
// cross stdin. No access to PostgreSQL, backup files or decryption keys.
import {createHash} from 'node:crypto';
import {existsSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

class Denied extends Error {}
function need(ok,reason='invalid'){if(!ok)throw new Denied(reason);}
const digest=raw=>createHash('sha256').update(raw).digest('hex');
const hex=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
const shape=(o,names)=>o && typeof o==='object' && !Array.isArray(o) &&
  Object.keys(o).sort().join(',')===names;
function valid(h){
  need(shape(h,'at,authority,chain,key,last,previous,seq,source,status') &&
    [h.authority,h.chain,h.key,h.last,h.source].every(hex) &&
    Number.isSafeInteger(h.seq) && h.seq>=0 && h.seq<=10000 &&
    Number.isSafeInteger(h.at) && h.at>0 &&
    (h.seq===0?h.previous===null:hex(h.previous)) &&
    ['writing','sealed','consumed'].includes(h.status));
}

function transition(state,row){
  const {action,head:h,target}=row;
  const last=state.row;
  need(shape(row,'action,head,previous,scope,target') && hex(row.scope) && row.scope===state.scope,'scope');
  need(row.previous===state.tip,'stale_receipt');
  valid(h);
  if(action==='enroll' || action==='rotate'){
    if(action==='enroll')need(!last,'already_enrolled');
    else need(last?.action==='complete' && h.source===last.target && h.at>=last.head.at,'rotation_boundary');
    need(h.seq===0 && h.status==='writing' && target===null,'base_required');
    need(!state.keys.has(h.key) && !state.chains.has(h.chain),'reuse');
    state.chains.add(h.chain);
    state.keys.add(h.key);
    state.sources.add(h.source);
  }else{
    const old=last?.head;
    need(old && h.chain===old.chain && h.key===old.key && h.source===old.source,'wrong_chain');
    if(action==='advance'){
      need(old.status==='writing' && h.status!=='consumed' && target===null,'closed');
      need(h.seq===old.seq+1 && h.previous===old.last && h.at>=old.at,'non_contiguous');
    }else if(action==='claim'){
      need(last.action==='advance' && old.status==='sealed' && JSON.stringify(h)===JSON.stringify(old),
        'not_releasable');
      need(hex(target) && !state.sources.has(target),'wrong_target');
    }else{
      need(action==='complete' && last.action==='claim' && target===last.target &&
        h.status==='consumed' && h.authority!==old.authority &&
        h.last===old.last && h.seq===old.seq && h.previous===old.previous && h.at===old.at,'wrong_completion');
    }
  }
  state.tip=digest(JSON.stringify(row));
  state.row=row;
}

function apply(input){
  need(process.permission && !process.permission.has('child') && !process.permission.has('worker'),'sandbox');
  // Never implicitly initialize an unavailable or truncated journal.
  const path=join(process.cwd(),'custody.sqlite');
  const first=input.action==='enroll';
  if(first)need(!existsSync(path),'already_enrolled');
  else{
    need(existsSync(path),'unavailable');
    const info=lstatSync(path);
    need(info.isFile() && info.nlink===1 && info.size>0,'unavailable');
  }
  const db=new DatabaseSync(path);
  try{
    db.exec('PRAGMA busy_timeout=10000; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;');
    if(first)db.exec('CREATE TABLE ledger (n INTEGER PRIMARY KEY, entry TEXT NOT NULL, tip TEXT NOT NULL UNIQUE) STRICT');
    need(db.prepare('PRAGMA quick_check').get().quick_check==='ok','ledger_integrity');
    const state={scope:input.scope,tip:null,chains:new Set(),keys:new Set(),sources:new Set()};
    let n=0;
    for(const row of db.prepare('SELECT n,entry,tip FROM ledger ORDER BY n').iterate()){
      need(row.n===++n,'ledger_gap');
      const parsed=JSON.parse(row.entry);
      need(JSON.stringify(parsed)===row.entry,'ledger_integrity');
      transition(state,parsed);
      need(state.tip===row.tip,'ledger_integrity');
    }
    need(first || n>0,'unavailable');
    if(input.action==='audit'){
      need(input.previous===state.tip,'stale_receipt');
    }else{
      transition(state,input);
      db.prepare('INSERT INTO ledger VALUES(?,?,?)').run(++n,JSON.stringify(input),state.tip);
    }
    db.exec('COMMIT');
    return {ok:true,n,tip:state.tip};
  }finally{db.close();}
}

try{
  let data='';
  for await(const chunk of process.stdin){data+=chunk;need(data.length<4096);}
  console.log(JSON.stringify(apply(JSON.parse(data))));
}catch(e){
  console.log(JSON.stringify({ok:false,reason:e instanceof Denied?e.message:'unavailable'}));
  process.exitCode=1;
}
