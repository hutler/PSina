// A22.3–4. Share a single PSina directory and actor with T165.
// Each RP still performs its own OIDC exchange and current access check.
import assert from 'node:assert/strict';
import {randomUUID,createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {withProduct} from '../../scripts/product-lab.mjs';
import {api} from '../../scripts/api-lab.mjs';
import {exchange} from '../../scripts/account-lab.mjs';
import {begin,provision} from '../../scripts/external-setup.mjs';
import {startProviders} from '../../scripts/external-lab.mjs';
import {publisher} from '../extensions/signature.mjs';
import {start} from '../sdk/live.mjs';
import {createJournal} from '../../activity/journal.mjs';
import {createPortal} from '../../activity/portal.mjs';
import {withShare} from './files.mjs';
import {withChat} from './chat.mjs';
import {access} from '../../scripts/access-lab.mjs';

const hash=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
let stage='setup';
async function setup({lab,owner,product,artists,project}){
  const artist=artists.a,writer=artists.b;
  const change=async(call,...args)=>{
    const {rows:[result]}=await lab.db.app.query('SELECT psina.'+call+' AS ok',args);
    assert.equal(result.ok,true);
  };
  await change("create_team($1,'tide','crew','Crew')",owner.id);
  await change("create_project($1,'north','North')",owner.id);
  await change("create_team($1,'north','guard','Guard')",owner.id);
  for(const person of [artist,writer,product])
    await change("add_team_member($1,'crew',$2,clock_timestamp()+interval '60 days')",owner.id,person.id);
  await change("add_team_member($1,'guard',$2,clock_timestamp()+interval '60 days')",owner.id,artist.id);
  lab.command('extension-admin',product.id,'enable');
  const signer=publisher(lab);
  signer.pin();
  for(const name of ['files','messenger','wiki']){
    const digest=signer.stage(signer.envelope(readFileSync('schemas/extensions/'+name+'.json')));
    await api(lab,product)('extensions/types',{digest,idempotency_key:randomUUID()});
  }
  return {lab,project,artist,writer,product,owner,admin:product,lead:owner};
}

async function changeProvider({lab,artist,owner},providers){
  const provider=providers.alpha;
  await provision(lab,owner,provider);
  const args=['policy','*','mfa','local,alpha'];
  assert.equal((await owner.client.post('external-approve',{args})).status,200);
  assert.equal(lab.command('external',...args).applied,true);
  provider.setUser({sub:'tide-artist'});
  const flow=async(client,purpose)=>{
    const {state,flow,callback}=await begin(lab,client,provider,purpose);
    const cb=await exchange(callback,lab.ca,'GET',{Cookie:flow});
    assert.equal(cb.status,303);
    assert.ok(cb.headers.location==='/account?external='+state);
    const headers={Cookie:[flow,client.cookie].filter(Boolean).join('; ')};
    const review=await client.post('external-review',{state},headers);
    assert.equal(review.status,200);
    assert.ok(review.body.login===artist.login && review.body.subject==='tide-artist' &&
      review.body.purpose===purpose && review.body.issuer===provider.config.issuer);
    assert.equal((await client.post('external-finish',{state,confirm:true},headers)).status,200);
  };
  await flow(artist.client,'link');
  const client=lab.client();
  await flow(client,'login');
  const info=await client.post('sessions');
  assert.equal(info.status,200);
  assert.equal(info.body.devices.find(d=>d.current)?.method,'alpha');
  assert.ok(info.body.login===artist.login && client.cookie!==artist.client.cookie);
  return {id:artist.id,client};
}

async function exercise(ctx,peers){
  const {lab,owner,artist,product}=ctx,cleanup=[];
  const result={commit:process.env.GITHUB_SHA,os:process.platform,binary:hash(lab.service),fourProducts:!!peers};
  const providers=await startProviders({issuer:lab.base,root:lab.db.root});
  cleanup.push(()=>providers.close());
  try{
    stage='wiki';
    const wiki=await start({...ctx,admin:api(lab,product),lead:api(lab,owner)},'wiki-shared','f',cleanup);
    const article={id:'readme',title:'Прибой'};
    wiki.wiki.put(article);
    await wiki.grant();
    const source=await wiki.source('g');
    const db=new DatabaseSync(':memory:');
    cleanup.push(()=>db.close());
    const journal=createJournal(db);
    await source.pull(journal);
    const portal=createPortal({journal,sources:[source]});
    const scope={studio:'tide',project:'tide',person:artist.id,session:randomUUID(),
      installations:['wiki-shared'],live:()=>true};
    stage='files';
    return await withShare(ctx,async share=>{
      stage='chat';
      return withChat(ctx,async chat=>{
        stage='local-file';
        result.file=await share.download(artist);
        stage='local-wiki';
        assert.deepEqual(await wiki.login(),[article]);
        const page=await portal.page(scope);
        assert.equal(page.total,1);
        const id=page.items[0].id;
        assert.deepEqual(await portal.open(scope,id),{installation:'wiki-shared',path:'/activity/readme'});
        const read=()=>wiki.read('/activity/readme');
        assert.deepEqual(JSON.parse((await read()).raw),article);
        stage='local-chat';
        result.local=await chat.login(artist);
        await chat.closePortal();
        result.portalStopped=true;
        stage='switch';
        const second=await changeProvider(ctx,providers);
        stage='external-products';
        if(peers)await peers.repeat(second);
        stage='external-file';
        assert.deepEqual(await share.download(second),result.file);
        stage='external-wiki';
        assert.deepEqual(await wiki.login(second),[article]);
        assert.deepEqual(JSON.parse((await read()).raw),article);
        stage='external-chat';
        result.external=await chat.login(second);
        async function withdraw(){
          stage='exclude';
          if(peers)result.syncMs=await peers.exclude();
          else await access(owner,'exclude',{project:'tide',subject:artist.id});
          stage='deny-chat';
          result.chat=await chat.deny();
          stage='deny-files';
          result.withdrawal=await share.deny();
          stage='deny-wiki';
          assert.equal((await wiki.sync()).assignments.length,0);
          assert.notEqual((await read()).status,200);
          assert.equal((await portal.page(scope)).total,0);
          await assert.rejects(portal.open(scope,id));
          stage='north';
          const north=await lab.db.migrator.query("SELECT count(*)::int AS n FROM psina.memberships WHERE project_id='north' AND principal_id=$1 AND status='active'",[artist.id]);
          assert.ok(north.rows[0].n>0);
          result.northPreserved=true;
          assert.equal((await second.client.post('sessions')).status,200);
          stage='block';
          const block=await lab.db.migrator.query("UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1 AND status='active'",[artist.id]);
          assert.equal(block.rowCount,1);
          for(const actor of [artist,second])assert.equal((await actor.client.post('sessions')).status,403);
          assert.notEqual((await read()).status,200);
          if(peers)await peers.denied();
        }
        if(peers){
          stage='checkpoint';
          const {restoreIssuer,fresh}=await import('../../scripts/m22/restore/rehearsal.mjs');
          const timings=await restoreIssuer(lab,{
            async afterBackup(){
              await withdraw();
              stage='issuer-restore';
            },
            async verify({db}){
              stage='restored-logins';
              for(const actor of [artist,second,owner,product])
                assert.equal((await actor.client.post('sessions')).status,403);
              assert.equal((await lab.client().post('login',{login:artist.login,
                password:artist.password,code:artist.codes[0]})).status,403);
              const row=await db.admin.query("SELECT status FROM psina.principals WHERE id=$1",[artist.id]);
              assert.equal(row.rows[0].status,'blocked');
              owner.client=(await fresh(lab,owner)).client;
              stage='restored-products';
              result.products=await peers.resync();
              stage='restored-files';
              const denied=await share.deny(true);
              assert.ok(denied.writerTokenReset && denied.generation>result.withdrawal.generation);
              stage='restored-wiki';
              assert.equal((await wiki.sync()).assignments.length,0);
              assert.notEqual((await read()).status,200);
              assert.equal((await portal.page(scope)).total,0);
              await assert.rejects(portal.open(scope,id));
              stage='restored-chat';
              await chat.recheck();
            }
          });
          result.restore={...timings,scope:'issuer_with_retained_product_stores',
            blockedLoginDenied:true,oldJumpDenied:true,oldFileDenied:true,oldDevicesDenied:true,
            independentCustodian:false,fullStudioRtoMeasured:false};
        }else await withdraw();
        assert.equal(hash(lab.service),result.binary);
        return {...result,blocked:true,oldJumpDenied:true,coreUnchanged:true};
      });
    });
  }finally{for(const close of cleanup.reverse())await close();}
}
export async function journey(ctx,peers){
  try{
    const result=await exercise(await setup(ctx),peers);
    writeFileSync(join(process.env.RUNNER_TEMP,'journey.json'),JSON.stringify(result)+'\n');
    return result;
  }catch(e){
    const frames=[...String(e.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,8).map(m=>m[1]+':'+m[2]);
    const n=v=>Number.isSafeInteger(v)?v:undefined;
    const reason=/^(element_\w+|denied|synapse_\w+|matrix_\d+|pilot_file_request)$/.test(e.message)?e.message:undefined;
    console.error(JSON.stringify({stage,reason,frames,actual:n(e.actual),expected:n(e.expected)}));
    throw Error('A22 journey failed');
  }
}
if(process.env.PSINA_M22==='services')await withProduct(ctx=>journey(ctx,null),{pilot:true});
