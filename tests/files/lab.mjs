import {withFiles as withStorage} from './database.mjs';
import {withIdentity} from './identity.mjs';
import {openStore} from '../../files/store.mjs';
import {scan} from '../../files/scan.mjs';
import {startFiles} from '../../files/server.mjs';

export async function withFiles(test,{now=Date.now,onBlock,scanner=scan,beforeMigration}={}){
  return withIdentity(ctx=>withStorage(async db=>{
    const messages=[];
    const store=await openStore({...db,now,scan:scanner});
    const options={...ctx.options,store,now,onBlock,log:s=>messages.push(s)};
    let app=await startFiles(options);
    const stop=async()=>{if(app)await app.close();app=null;};
    const restart=async()=>{
      await stop();
      const current=await openStore({...db,now,scan:scanner});
      app=await startFiles({...options,store:current});
    };
    try{
      return await test({...ctx,storage:db,origin:app.origin,store,stop,restart,
        logs:()=>messages.join('\n'),metrics:()=>app.metrics()});
    }finally{await stop();}
  }),{beforeMigration});
}
