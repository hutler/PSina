import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createJournal,createOutbox } from '../../activity/journal.mjs';
import { createPortal } from '../../activity/portal.mjs';
import { filesProduct,installPostgres,postgresFeed } from '../../activity/products/index.mjs';
import { exchange } from '../../scripts/account-lab.mjs';
import { withFiles } from '../files/lab.mjs';
import { png } from '../files/fixtures.mjs';

export const channel=(source,installation)=>({source,studio:'tide',project:'tide',installation});

export async function inspect(root,feed,product,subject,test){
  const {binding}=feed;
  const receiver=new DatabaseSync(join(root,randomUUID()+'.db'));
  const sender=new DatabaseSync(join(root,randomUUID()+'.db'));
  try{
    const journal=createJournal(receiver),outbox=createOutbox(sender);
    const portal=createPortal({journal,sources:[{binding,...product}]});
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
    async function visible(events,person=subject){
      const ids=await read(events,person);
      assert.equal(ids.length,1);
      const event=events.find(e=>e.event_id===ids[0]);
      assert.ok(event);
      const ctx=context(person);
      const page=await portal.page(ctx,{source:binding.source});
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
    assert.equal(journal.issues(binding).length,0);
    return {...details,positions:outbox.status(binding).sequence,duplicateDelivered:true,
      portalOpened:true,wrongBindingDenied:true,revocationChecked:true};
  }finally{sender.close();receiver.close();}
}

export function files(){
  return withFiles(async ctx=>{
    const {storage,people:{anna,ilya,vera},origin,lab}=ctx;
    const binding=channel('files',ctx.installation);
    await installPostgres(storage.admin,binding);
    const feed=await postgresFeed(storage.pool,binding);
    const product=filesProduct({...ctx,feed,clientId:ctx.options.clientId});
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
    await product.signIn(await ctx.login(ilya));
    await product.signIn(await ctx.login(vera));
    const grant=recipient=>write('/shares',{file:file.id,recipient:recipient.id});
    const first=await grant(ilya);
    const second=await grant(vera);
    return inspect(storage.db.root,feed,product,ilya.id,async({sync,visible,denied})=>{
      const before=await sync();
      assert.equal(before.length,2);
      const event=await visible(before);
      assert.equal(event.object_id,first.id);
      assert.equal((await visible(before,vera.id)).object_id,second.id);
      await denied(event,vera.id);
      const path=product.path(event);
      assert.equal(path,'/shares/'+first.id);
      assert.equal((await request(path,reader)).status,200);
      await write(path+'/revoke',{},200);
      await denied(event); // native denial wins even before the next relay
      assert.equal((await request(path,reader)).status,404);
      assert.deepEqual((await sync()).map(e=>e.object_id),[second.id]);
      const next=await grant(ilya);
      assert.notEqual(next.id,first.id);
      assert.equal((await visible(await sync())).object_id,next.id);
      await denied(event);
      return {newId:true,oldLinkDenied:true,recipientIsolation:true};
    });
  });
}
