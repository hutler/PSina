// Reusable T155 exercise on each real product fixture. No test private key,
// token, subject, product content or raw snapshot goes into the artifact.
import assert from 'node:assert/strict';
import {X509Certificate} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {peer} from './mtls.mjs';
import {inspect} from './operations/diagnostics.mjs';
import {bytes,sha} from './operations/operator.mjs';
import {rehearse} from './operations/rehearsal.mjs';
import {adapter,signing,tls} from './operations/rotation.mjs';

const keyId=result=>JSON.parse(Buffer.from(result.idToken.split('.')[0],'base64url')).kid;
const byId=(a,b)=>a.request_id.localeCompare(b.request_id);

export async function exerciseMaintenance({lab,site}){
  const {db}=lab,{installation,subject,kind}=site;
  const path=name=>join(db.root,'tls',name+'.pem');
  const c={server:join(db.root,'server.json'),migration:lab.migration,binary:lab.service,
    rotation:join(db.root,'rotation'),installation};
  const old=peer(lab,site.peerName),next=peer(lab,'d');
  const snapshot={action:'snapshot',schema_version:1};
  const before=await site.login();
  assert.ok(await site.check(before.accessToken));
  const assignments=(await site.send({action:'snapshot'})).assignments.sort(byId);
  const target=site.targets[0];
  const matches=assignments.filter(x=>x.principal_id===subject && x.operation===target.operation &&
    x.object_type===target.object_type && x.object_id===target.object_id);
  assert.equal(matches.length,1);
  const revoked=matches[0].request_id;
  const {kid}=await signing(null,{...c,action:'stage'});
  assert.notEqual(kid,keyId(before));
  const expected=sha(new X509Certificate(bytes(path('cert'))).raw);
  const candidate={...c,expected,certificate:path('next-cert'),privateKey:path('next-key')};
  await assert.rejects(tls(null,{...candidate,privateKey:path('other')}));
  assert.ok((await inspect(db.migrator,c)).alerts.includes('rotation_failed'));
  await lab.shutdown();
  const leaf=await tls(null,candidate);
  assert.notEqual(leaf.fingerprint,expected);
  await lab.restart();
  await adapter(db.migrator,{...c,expected:old.fingerprint,certificate:path('d-cert')});
  assert.equal((await old.post(installation,snapshot)).status,403);
  await assert.rejects(db.migrator.query('SELECT psina.rotate_adapter($1,$2,$3)',
    [installation,next.fingerprint,old.fingerprint]));
  site.replaceTransport('d');
  await site.sync();
  await delay(5100);
  await signing(null,{...c,action:'activate',kid});
  const after=await site.login();
  assert.equal(keyId(after),kid);
  assert.ok(await site.check(after.accessToken));
  assert.deepEqual((await site.send({action:'snapshot'})).assignments.sort(byId),assignments);
  const normal=await inspect(db.migrator,c);
  assert.ok(normal.ready && normal.tlsSeconds>0 && !normal.alerts.includes('rotation_failed'));
  let lagMs,remaining;
  const recovery=await rehearse(lab,{
    resume:true,
    async afterBackup(){
      site.stopAdapter();
      await site.revoke(target,{offline:true});
      await delay(10100);
      const late=await inspect(db.migrator,c);
      assert.ok(late.alerts.includes('adapter_offline') && late.alerts.includes('withdrawal_overdue'));
      lagMs=late.metrics.withdrawal_ms;
    },
    async verify(){
      assert.equal((await old.post(installation,snapshot)).status,403);
      const restored=await next.post(installation,snapshot);
      assert.equal(restored.status,200);
      const {sequence,generation,assignments:actual,pending}=restored.body;
      const expected=assignments.filter(x=>x.request_id!==revoked);
      assert.deepEqual(actual.sort(byId),expected);
      remaining=actual.length;
      assert.ok(pending.some(x=>x.request_id===revoked && x.action==='revoke'));
      const check=await next.post(installation,{...target,schema_version:1,action:'check',
        principal_id:subject,local_id:site.local_id,project_id:site.project,sequence,generation,
        access_token:after.accessToken});
      assert.equal(check.status,200);
      assert.equal(check.body.allowed,false);
      await assert.rejects(site.rp.userinfo(after.accessToken));
    }
  });
  assert.ok(recovery.oldGrantsRevoked && recovery.sameData && recovery.rpoMs<=86400000 &&
    recovery.rtoMs<=3600000);
  assert.ok((await inspect(db.migrator,c)).alerts.includes('withdrawal_overdue'));
  await site.startAdapter();
  assert.equal(await site.check(after.accessToken),false);
  const ack=await inspect(db.migrator,c);
  assert.equal(ack.metrics.withdrawal_ms,0);
  assert.ok(!ack.alerts.includes('withdrawal_overdue'));
  await site.grant(target);
  assert.ok(await site.check((await site.login()).accessToken));
  const report={T155:kind,commit:process.env.GITHUB_SHA,os:process.platform,recovery,
    tlsRotated:true,signingRotated:true,oldPeerDenied:true,oldSessionDenied:true,
    assignments:assignments.length,remaining,deadlinesEqual:true,lagMs,
    afterAckMs:ack.metrics.withdrawal_ms,newApproval:true};
  writeFileSync(join(process.env.RUNNER_TEMP,'maintenance-'+kind+'.json'),JSON.stringify(report));
  console.log(JSON.stringify(report));
}
