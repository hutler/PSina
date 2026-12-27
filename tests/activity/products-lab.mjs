import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createJournal,createOutbox } from '../../activity/journal.mjs';
import { channel as capabilityChannel,createPortal } from '../../activity/portal.mjs';
import { filesProduct,installPostgres,postgresFeed,prunePostgres,pruneSQLite } from '../../activity/products/index.mjs';
import { exchange } from '../../scripts/account-lab.mjs';
import { withFiles } from '../files/lab.mjs';
import { png } from '../files/fixtures.mjs';

export const channel=(source,installation)=>({source,studio:'tide',project:'tide',installation});

async function retention(owner,binding,sender){
  const {stream,sequence}=sender.status(binding);
  if(owner instanceof DatabaseSync){
    owner.exec('BEGIN IMMEDIATE');
    try{
      assert.equal(pruneSQLite(owner,binding,sender),0);
      owner.prepare('UPDATE activity_event SET ms=0 WHERE stream=? AND seq=1').run(stream);
      assert.equal(pruneSQLite(owner,binding,sender),1);
      assert.equal(pruneSQLite(owner,binding,sender),0);
      assert.equal(owner.prepare('SELECT seq FROM activity_stream WHERE stream=?').get(stream).seq,sequence);
    }finally{owner.exec('ROLLBACK');}
  }else{
    await owner.query('BEGIN');
    try{
      assert.equal(await prunePostgres(owner,binding,sender),0);
      await owner.query('UPDATE product_activity.events SET ms=0 WHERE stream=$1 AND seq=1',[stream]);
      assert.equal(await prunePostgres(owner,binding,sender),1);
      assert.equal(await prunePostgres(owner,binding,sender),0);
      const {rows:[row]}=await owner.query('SELECT seq FROM product_activity.streams WHERE stream=$1',[stream]);
      assert.equal(Number(row.seq),sequence);
    }finally{await owner.query('ROLLBACK');}
  }
}

export async function inspect(root,owner,feed,product,subject,test){
  const {binding}=feed;
  const receiver=new DatabaseSync(join(root,randomUUID()+'.db'));
  const sender=new DatabaseSync(join(root,randomUUID()+'.db'));
  try{
    const journal=createJournal(receiver),outbox=createOutbox(sender);
    const portal=createPortal({journal,sources:[{binding,...product,async resolve(input){
      const start=performance.now();
      try{
        const ids=await product.resolve(input);
        console.log(JSON.stringify({check:binding.source,op:input.operation,result:ids.length,
          ms:Math.round(performance.now()-start),expired:input.signal.aborted}));
        return ids;
      }catch(error){
        console.log(JSON.stringify({check:binding.source,op:input.operation,failed:true}));
        throw error;
      }
    }}]});
    const matrix=[];
    const context=person=>({studio:binding.studio,person,session:'s',project:binding.project,
      installations:[binding.installation],live:()=>true});
    async function sync(){
      while(await feed.relay(outbox)===100){}
      const state=outbox.status(binding);
      assert.ok(state.sequence>0);
      while(outbox.status(binding).pending>0){
        const batch=outbox.pending(binding);
        assert.ok(batch.length>0);
        // The first acknowledgement is lost. No second feed entry.
        journal.accept(binding,batch);
        outbox.flush(binding,journal);
      }
      assert.ok(!outbox.status(binding).reconcile);
      const events=journal.list(binding);
      assert.equal(await feed.relay(outbox),0);
      assert.equal(new Set(events.map(e=>e.object_id)).size,events.length);
      assert.ok(!/https?:|[\\/]|@|\.png|marker|attachment|dump|private|bearer/i.test(JSON.stringify(events)));
      return events;
    }
    const read=(events,person=subject,context=binding)=>product.resolve({
      binding:context,events,person,operation:'read',signal:AbortSignal.timeout(5000)});
    const view=(event,person=subject)=>product.view({binding,event,person,signal:AbortSignal.timeout(5000)});
    const open=(event,person=subject)=>product.resolve({
      binding,person,events:[event],operation:'open',signal:AbortSignal.timeout(5000)});
    async function denied(event,person=subject){
      assert.deepEqual(await open(event,person),[]);
      assert.equal(await view(event,person),null);
      const ctx=context(person);
      await assert.rejects(portal.open(ctx,portal.cardId(ctx,binding,event)));
    }
    async function visible(events,{allow,hide,person=subject}){
      // The oracle comes from the source operation, before invoking either
      // the policy resolver or the portal. Never use a returned card as truth.
      const expected=Object.freeze({allow,hide:Object.freeze([...hide]),person});
      const refs=await Promise.all(events.map(async event=>(await feed.current(event)).ref));
      const all=allow===null?[...hide]:[allow,...hide];
      assert.deepEqual([...refs].sort(),all.sort());
      const event=allow===null?null:events[refs.indexOf(expected.allow)];
      const ids=event?[event.event_id]:[];
      matrix.push({allowed:ids.length,hidden:expected.hide.length});
      assert.deepEqual(await read(events,expected.person),ids);
      const ctx=context(person);
      const page=await portal.page(ctx,{source:binding.source});
      if(!event){
        assert.deepEqual(page,{items:[],total:0,counts:{},next:null});
        for(const hidden of events)await denied(hidden,person);
        return null;
      }
      assert.equal(page.total,1);
      assert.deepEqual(page.counts,{[binding.source]:1});
      const [card]=page.items;
      assert.equal(card.id,portal.cardId(ctx,binding,event));
      const result=await portal.open(ctx,card.id);
      assert.equal(result.installation,binding.installation);
      if(binding.source==='files')assert.equal(result.path,product.path(event));
      else assert.deepEqual(result.view,await view(event,person));
      assert.deepEqual(await open(event,person),ids);
      assert.deepEqual(await read(events,person,{...binding,installation:'unrelated'}),[]);
      assert.deepEqual(await read(events,person,{...binding,project:'north'}),[]);
      assert.deepEqual(await read(events,person,{...binding,studio:'other'}),[]);
      await denied({...event,event_id:randomUUID()},person);
      if(binding.source!=='files')assert.equal(product.path(event),null);
      return event;
    }
    const details=await test({sync,read,view,visible,denied});
    await retention(owner,binding,outbox);
    assert.equal(await feed.relay(outbox),0);
    assert.equal(journal.issues(binding).length,0);
    assert.ok(matrix.some(r=>r.allowed===1) && matrix.some(r=>!r.allowed && r.hidden>0));
    return {...details,matrix,positions:outbox.status(binding).sequence,duplicateDelivered:true,
      pruned:true,portalOpened:true,wrongBindingDenied:true,revocationChecked:true};
  }finally{sender.close();receiver.close();}
}

export function files(){
  return withFiles(async ctx=>{
    const {storage,people:{anna,ilya,vera},origin,lab}=ctx;
    const binding=channel('files',ctx.installation);
    await installPostgres(storage.admin,binding);
    const feed=await postgresFeed(storage.pool,binding);
    function measure(stage,fn){
      return async(...args)=>{
        const start=performance.now();
        let success=false,delay;
        const samples={};
        const poll=stage==='decision'?setInterval(async()=>{
          const {rows}=await lab.db.admin.query(`SELECT state,wait_event_type,wait_event,
            CASE WHEN query LIKE '%psina.files_rpc%' THEN 'decision' ELSE 'other' END AS op
            FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND state <> 'idle'`);
          const tag=rows.map(r=>[r.op,r.state,r.wait_event_type,r.wait_event].join('/')).join(',')||'none';
          samples[tag]=(samples[tag]||0)+1;
        },40):null;
        try{const result=await fn(...args);success=true;if(stage==='decision')delay=Date.now()-result.checkedAt;return result;}
        finally{clearInterval(poll);console.log(JSON.stringify({stage,success,ms:Math.round(performance.now()-start),delay,samples}));}
      };
    }
    const product=filesProduct({...ctx,feed:{...feed,current:measure('current',feed.current)},
      store:{...ctx.store,tx:measure('tx',ctx.store.tx)},authority:measure('decision',ctx.authority),
      clientId:ctx.options.clientId});
    const request=(path,headers={},method='GET',body)=>exchange(origin+path,lab.ca,method,headers,body);
    async function session(person){
      const start=await request('/login');
      const auth=await exchange(start.headers.location,lab.ca,'GET',{Cookie:person.client.cookie});
      const cb=await exchange(auth.headers.location,lab.ca,'GET',{Cookie:start.headers['set-cookie'][0].split(';')[0]});
      assert.equal(cb.status,303);
      const headers={Cookie:cb.headers['set-cookie'][0].split(';')[0],'X-PSina':'1'};
      const account=await request('/session',headers);
      assert.equal(account.status,200);
      return {...headers,'X-CSRF':JSON.parse(account.raw).csrf};
    }
    const writer=await session(anna),reader=await session(ilya);
    const write=async(path,input,expected=201)=>{
      const image=Buffer.isBuffer(input);
      const data=image?input:Buffer.from(JSON.stringify(input));
      const response=await request(path,{...writer,Origin:origin,'Content-Length':data.length,
        'Idempotency-Key':randomUUID(),...(image?{'Content-Type':'image/png','X-Filename':randomUUID()+'.png'}:
          {'Content-Type':'application/json'})},'POST',data);
      assert.equal(response.status,expected);
      return JSON.parse(response.raw);
    };
    const file=await write('/files',png);
    assert.equal(file.state,'ready');
    const ilyaSession=await ctx.login(ilya);
    await product.signIn(ilyaSession);
    await product.signIn(await ctx.login(vera));
    const grant=recipient=>write('/shares',{file:file.id,recipient:recipient.id});
    const first=await grant(ilya);
    const second=await grant(vera);
    return inspect(storage.db.root,storage.admin,feed,product,ilya.id,async({sync,visible,denied})=>{
      const before=await sync();
      assert.equal(before.length,2);
      const event=await visible(before,{allow:first.id,hide:[second.id]});
      assert.equal(event.object_id,first.id);
      assert.equal((await visible(before,{allow:second.id,hide:[first.id],person:vera.id})).object_id,second.id);
      await denied(event,vera.id);
      const channel=capabilityChannel({binding,...product});
      const active={studio:binding.studio,person:ilya.id,session:'s',project:binding.project,
        installations:[binding.installation],live:()=>true};
      const old=channel.issue(active,'open',[event]);
      product.signOut(ilya.id,ilyaSession.claims.sid);
      await product.signIn(await ctx.login(ilya));
      await assert.rejects(channel.consume(old,active,'open',[event],AbortSignal.timeout(1000)));
      const path=product.path(event);
      assert.equal(path,'/shares/'+first.id);
      assert.equal((await request(path,reader)).status,200);
      await write(path+'/revoke',{},200);
      await denied(event); // native denial wins even before the next relay
      assert.equal((await request(path,reader)).status,404);
      await visible(await sync(),{allow:null,hide:[second.id]});
      const next=await grant(ilya);
      assert.notEqual(next.id,first.id);
      assert.equal((await visible(await sync(),{allow:next.id,hide:[second.id]})).object_id,next.id);
      await denied(event);
      return {newId:true,oldLinkDenied:true,recipientIsolation:true,staleSessionProofDenied:true};
    });
  });
}
