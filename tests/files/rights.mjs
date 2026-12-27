// T194. Run as a standalone integration check on the M19 lab build.
import assert from 'node:assert/strict';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import { createClient } from '../../examples/oidc/client.mjs';
import { createAuthority } from '../../files/authority.mjs';
import { peer } from '../../scripts/mtls.mjs';
import { withIdentity } from './identity.mjs';

await withIdentity(async ctx=>{
  const {lab,people,authority:check,authorityConfig,installation,project,login,rp}=ctx;
  const {anna,ilya,vera,other,north}=people;
  const auth=async person=>({actor:person.id,accessToken:(await login(person)).accessToken});
  const writer=await auth(anna), reader=await auth(ilya), extra=await auth(vera), guest=await auth(other);
  const denied=request=>assert.rejects(request,{message:'denied'});
  const upload={...writer,owner:anna.id,operation:'file.upload'};
  const create={...writer,owner:anna.id,recipient:ilya.id,operation:'share.create'};
  const read={...reader,owner:anna.id,recipient:ilya.id,operation:'file.read'};
  assert.ok((await check({...guest,operation:'session'})).name);
  await denied(check({...guest,owner:other.id,operation:'file.upload'}));
  await denied(check({...create,recipient:other.id}));
  await denied(check({...read,owner:other.id}));
  await denied(check.recipients(guest));
  await login(north,403);
  await check(upload);
  await check({...upload,operation:'share.revoke'});
  const eligible=(await check.recipients(writer)).map(person=>person.id);
  assert.deepEqual(eligible.sort(),[ilya.id,vera.id].sort());
  const pair=await check(create);
  assert.ok(pair.expiresAt-pair.checkedAt>168*3600000);
  assert.equal((await check(read)).generation,pair.generation);
  const second=await check({...create,recipient:vera.id});
  assert.notEqual(pair.generation,second.generation);

  // Exercise the server decision independently of the local input guards.
  const wire={schema_version:1,action:'files-check',operation:'file.read',access_token:reader.accessToken,
    project_id:project,principal_id:ilya.id,owner:anna.id,recipient:ilya.id};
  for(const [changes,leaf] of [[{},'b'],[{project_id:'north'}],[{principal_id:anna.id}],
    [{recipient:vera.id}],[{access_token:extra.accessToken}],[{owner:other.id}],
    [{object_id:'arbitrary'}],[{operation:'file.upload'}]]){
    const reply=await peer(lab,leaf??'a').post(installation,{...wire,...changes});
    assert.equal(reply.status,403);
    assert.deepEqual(reply.body,{error:'denied'});
  }
  const redirectUri='https://127.0.0.3:12345/callback';
  const wrong=lab.command('oidc-client','web',redirectUri,'https://127.0.0.3:12345/backchannel');
  const foreign=await createClient({issuer:lab.base,ca:lab.ca,clientId:wrong.client_id,
    clientSecret:wrong.client_secret,redirectUri});
  const badToken=(await login(ilya,303,foreign)).accessToken;
  await denied(check({...read,accessToken:badToken}));
  await denied(createAuthority({...authorityConfig,project:'north'})(read));
  await assert.rejects(lab.db.app.query("SELECT * FROM psina.file_basis('a','b','c','file.read')"),{code:'42501'});

  await ctx.exclude(ilya);
  await denied(check(read));
  await denied(check(create));
  assert.equal((await check({...create,recipient:vera.id})).generation,second.generation);
  await ctx.restoreMember(ilya);
  await denied(check(read));
  const replacement=await check(create);
  assert.notEqual(replacement.generation,pair.generation);
  const next=await auth(ilya);
  assert.equal((await check({...read,...next})).generation,replacement.generation);
  await rp.revoke(next.accessToken);
  await denied(check({...read,...next}));

  // Shorten the actual other party's team basis. No artificial token
  // lifetime or test-only authority is substituted for an online check.
  const {rows:[expiry]}=await lab.db.migrator.query(
    "UPDATE psina.team_members SET ends_at=clock_timestamp()+interval '10 minutes',version=version+1 "+
    "WHERE team_id='crew' AND principal_id=$1 AND status='active' "+
    "RETURNING floor(extract(epoch FROM ends_at)*1000)::bigint AS deadline",[vera.id]);
  assert.equal((await check({...create,recipient:vera.id})).expiresAt,Number(expiry.deadline));
  await lab.db.migrator.query(
    "UPDATE psina.sessions SET mfa=clock_timestamp()-interval '6 minutes' WHERE principal_id=$1",[vera.id]);
  const stale={...extra,owner:vera.id,operation:'file.upload'};
  await denied(check(stale));
  await denied(check({...stale,operation:'share.create',recipient:anna.id}));
  await denied(check({...stale,operation:'share.revoke'}));
  await check({...extra,operation:'file.read',owner:anna.id,recipient:vera.id});
  await lab.db.migrator.query("UPDATE psina.principals SET status='blocked',version=version+1 WHERE id=$1",[vera.id]);
  await denied(check({...create,recipient:vera.id}));
  await denied(check({...extra,operation:'session'}));

  await lab.shutdown();
  await assert.rejects(check(upload),{message:'unavailable'});
  await lab.restart();
  await check(upload);
  await ctx.pause();
  await denied(check(upload));
  await check.sync();
  const report=JSON.stringify({test:'T194',commit:process.env.GITHUB_SHA,os:process.platform,
    oidc:true,mtls:true,projectIsolation:true,livePair:true,rehireChangedGeneration:true,
    mfaChecked:true,offlineDenied:true,pauseDenied:true});
  writeFileSync(join(process.env.RUNNER_TEMP,'a19','rights.json'),report);
  console.log(report);
});
