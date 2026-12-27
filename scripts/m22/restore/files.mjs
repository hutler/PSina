// Joint recovery of the real file service and issuer. A distinct file
// cluster retains its independent withdrawal journal and installation epoch.
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdirSync,writeFileSync} from 'node:fs';
import {request} from 'node:https';
import {dirname,join} from 'node:path';
import {exchange} from '../../account-lab.mjs';
import {access} from '../../access-lab.mjs';
import {backup,restore,reconcile} from '../../../files/maintenance.mjs';
import {withFiles} from '../../../tests/files/lab.mjs';
import {png} from '../../../tests/files/fixtures.mjs';

function client({lab,origin}){
  const send=(path,headers,body,method=body?'POST':'GET')=>new Promise((resolve,reject)=>{
    const req=request(origin+path,{method,headers,agent:false,ca:lab.ca,signal:AbortSignal.timeout(30000)},res=>{
      const chunks=[];
      res.on('data',chunk=>chunks.push(chunk));
      res.on('error',reject);
      res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,bytes:Buffer.concat(chunks)}));
    });
    req.on('error',reject);
    req.end(body);
  });
  async function login(person){
    const start=await exchange(origin+'/login',lab.ca,'GET');
    assert.ok(start.status===303 && start.headers.location.startsWith(lab.base+'/oidc/authorize?'));
    const auth=await exchange(start.headers.location,lab.ca,'GET',{Cookie:person.client.cookie});
    assert.ok([302,303].includes(auth.status) && auth.headers.location.startsWith(origin+'/callback?'));
    const done=await exchange(auth.headers.location,lab.ca,'GET',{Cookie:start.headers['set-cookie'][0].split(';')[0]});
    assert.equal(done.status,303);
    const headers={Cookie:done.headers['set-cookie'][0].split(';')[0],'X-PSina':'1'};
    const reply=await send('/session',headers);
    assert.equal(reply.status,200);
    const session=JSON.parse(reply.bytes);
    assert.ok(session.person.id===person.id && session.csrf);
    return {...headers,'X-CSRF':session.csrf};
  }
  async function post(actor,path,data,expected=201,key=randomUUID()){
    const body=Buffer.isBuffer(data)?data:Buffer.from(JSON.stringify(data));
    const reply=await send(path,{...actor,Origin:origin,'Idempotency-Key':key,'Content-Length':body.length,
      ...(Buffer.isBuffer(data)?{'Content-Type':'image/png','X-Filename':'sample.png'}:
        {'Content-Type':'application/json'})},body);
    assert.equal(reply.status,expected);
    return reply.bytes.length?JSON.parse(reply.bytes):null;
  }
  const route=share=>'/shares/'+share.id+'/content';
  async function read(actor,share){
    const reply=await send(route(share),actor);
    assert.equal(reply.status,200);
    assert.ok(reply.bytes.equals(png));
  }
  async function deny(actor,share){
    for(const [method,headers] of [['GET',actor],['HEAD',actor],['GET',{...actor,Range:'bytes=0-8'}]]){
      const reply=await send(route(share),headers,undefined,method);
      assert.equal(reply.status,404);
      assert.equal(reply.bytes.length,0);
      assert.equal(reply.headers['cache-control'],'no-store');
      for(const field of ['etag','content-range','content-type','content-disposition','last-modified'])
        assert.equal(reply.headers[field],undefined);
    }
  }
  return {login,post,read,deny};
}

export function filesRestore({step,fresh,restoreIssuer}){
  return withFiles(async ctx=>{
    const {lab,people,storage}=ctx;
    const {anna,ilya,vera,lead}=people;
    const web=client(ctx);
    const owner=await web.login(anna),reader=await web.login(ilya),control=await web.login(vera);
    const version=await web.post(owner,'/files',png);
    assert.equal(version.state,'ready');
    const share=recipient=>({file:version.id,recipient:recipient.id,hours:24});
    const key=randomUUID();
    const removed=await web.post(owner,'/shares',share(ilya));
    const withdrawn=await web.post(owner,'/shares',share(vera),201,key);
    const retained=await web.post(owner,'/shares',share(vera));
    await web.read(reader,removed);
    await web.read(control,withdrawn);
    await web.read(control,retained);
    step('files_encrypted_base');
    const base=dirname(storage.root),archive=join(base,'archive'),keyFile=join(base,'archive-key');
    mkdirSync(archive,{mode:0o700});
    writeFileSync(keyFile,randomBytes(32),{mode:0o600,flag:'wx'});
    const profile={...storage,now:Date.now,archive,keyFile};
    const image=await backup(profile);
    assert.equal(image.objects,1);
    const revocation=async()=>{
      const {rows:[row]}=await storage.admin.query('SELECT revoked_at FROM files.withdrawals WHERE share_id=$1',
        [withdrawn.id]);
      assert.ok(row?.revoked_at);
      return row.revoked_at;
    };
    let confirmed;
    const timings=await restoreIssuer(lab,{
      async afterBackup(){
        step('files_withdraw_after_base');
        await web.post(owner,'/shares/'+withdrawn.id+'/revoke',{},200);
        confirmed=await revocation();
        await ctx.exclude(ilya);
        await web.deny(reader,removed);
        await web.deny(control,withdrawn);
        await web.read(control,retained);
        await ctx.stop();
      },
      async verify(){
        step('files_restore_fenced');
        const imageState=await restore(profile);
        assert.ok(imageState.epoch===2 && !imageState.verified && imageState.digest===image.digest);
        const {rows:[original]}=await storage.admin.query(
          'SELECT count(*)::int AS active FROM files.shares WHERE revoked_at IS NULL');
        assert.equal(original.active,3);
        await assert.rejects(ctx.restart(),{message:'unavailable'});
        assert.equal(await revocation(),confirmed);
        const proof=await reconcile(profile);
        assert.ok(proof.verified && proof.epoch===2 && proof.objects===1 && proof.revoked===3);
        assert.equal(await revocation(),confirmed);
        step('files_online_recheck');
        await ctx.restart();
        await web.deny(reader,removed);
        await web.deny(control,retained);
        const authorized=await web.login(await fresh(lab,vera));
        const writer=await web.login(await fresh(lab,anna));
        const excluded=await fresh(lab,ilya);
        await ctx.login(excluded,403);
        const state=await access(await fresh(lab,lead),'matrix',{project:ctx.project,subject:ilya.id});
        assert.equal(state.rights.length,0);
        await web.deny(authorized,withdrawn);
        await web.deny(authorized,retained);
        await web.post(writer,'/shares',share(ilya),404);
        await web.post(writer,'/shares',share(vera),404,key);
        const replacement=await web.post(writer,'/shares',share(vera));
        assert.ok(![removed.id,withdrawn.id,retained.id].includes(replacement.id));
        await web.read(authorized,replacement);
        await web.deny(authorized,withdrawn);
        await web.deny(authorized,retained);
      }
    });
    return {...timings,issuerAndFiles:true,separateDatabases:true,oldTransfersFenced:3,
      fileEpoch:2,readBeforeReconcileDenied:true,withdrawalPreserved:true,removedMemberDenied:true,
      oldKeyDenied:true,deniedBytes:0,rangeDenied:true,reissuedBytesMatched:true};
  });
}
