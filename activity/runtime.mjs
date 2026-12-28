import {DatabaseSync} from 'node:sqlite';
import {dirname,isAbsolute} from 'node:path';
import {bytes,privatePath,save} from '../scripts/operations/operator.mjs';
import {existsSync} from 'node:fs';
import {createJournal} from './journal.mjs';
import {remoteSource} from './transport.mjs';
import {createPortal} from './portal.mjs';
import {identifier,requireValid as need,validateBinding} from './contract.mjs';

export function startConsumer({db,studio,sources,interval=1000}){
  need(identifier(studio) && sources.length>0 && sources.length<=128 &&
    sources.every(s=>s.binding.studio===studio));
  const journal=createJournal(db);
  const clients=sources.map(source=>{
    let available=false,reset=true,inFlight;
    const required=()=>need(available);
    async function poll(){
      if(inFlight)return inFlight;
      inFlight=(async()=>{
        try{
          const state=await source.pull(journal,reset);
          reset=Boolean(state?.reconcile);
          available=!reset;
        }catch{
          available=false;
        }
      })().finally(()=>{inFlight=null;});
      return inFlight;
    }
    return {poll,drain:()=>inFlight,binding:source.binding,path:source.path,
      async resolve(input){required();const result=await source.resolve(input);required();return result;},
      async view(input){required();const result=await source.view(input);required();return result;}};
  });
  const portal=createPortal({journal,sources:clients});
  // No shared availability gate: an unreachable service never delays another.
  const poll=()=>Promise.all(clients.map(c=>c.poll()));
  void poll();
  const timer=setInterval(poll,interval);
  const cleanup=setInterval(()=>journal.clean(),3600000);
  const product={files:'studio.files',potask:'potaskuha',lode:'lode',smelter:'smelter',shnir:'shnir',wiki:'studio.wiki'};
  const matches=(project,card)=>clients.some(({binding:b})=>b.project===project &&
    b.installation===card.id && product[b.source]===card.product);
  return {...portal,studio,poll,matches,async close(){
    clearInterval(timer);clearInterval(cleanup);
    for(const source of sources)source.close();
    await Promise.all(clients.map(c=>c.drain()));
  }};
}

// Operator-owned profile. No module paths or executable plug-ins in the profile.
export function loadActivity(path){
  privatePath(path);
  const {studio,database,sources}=JSON.parse(bytes(path));
  need(isAbsolute(database) && Array.isArray(sources));
  privatePath(dirname(database));
  if(!existsSync(database))save(database,Buffer.alloc(0));
  privatePath(database);
  const clients=sources.map(s=>{
    privatePath(s.key_file);
    const binding=validateBinding({studio,project:s.project,installation:s.installation,source:s.source});
    return remoteSource({origin:s.origin,binding,serverFingerprint:s.server_sha256,
      ca:bytes(s.ca_file),cert:bytes(s.cert_file),key:bytes(s.key_file)});
  });
  const db=new DatabaseSync(database);
  try{
    const consumer=startConsumer({db,studio,sources:clients});
    return {...consumer,async close(){await consumer.close();db.close();}};
  }catch(error){db.close();throw error;}
}
