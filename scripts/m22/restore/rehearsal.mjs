// A22.5. Two independent disposable topologies. No system service changes.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync,renameSync,writeFileSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {rehearse} from '../../operations/rehearsal.mjs';
import {locked} from '../../operations/backup.mjs';
import {restore} from '../../operations/recovery.mjs';
import {bytes,save} from '../../operations/operator.mjs';
import {registryRestore} from './registry.mjs';
import {filesRestore} from './files.mjs';

const {RUNNER_TEMP:temp,GITHUB_SHA:commit}=process.env;
const digest=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
const read=file=>JSON.parse(readFileSync(file));
let stage='preflight';
const step=name=>{stage=name;};

export async function fresh(lab,person){
  const client=lab.client(person.login);
  const {status}=await client.post('login',{login:person.login,password:person.password,code:person.codes[0]});
  assert.equal(status,200);
  assert.ok(client.cookie && client.csrf && client.cookie!==person.client.cookie);
  return {...person,client};
}

export async function restoreIssuer(lab,{afterBackup,verify}){
  let oldHead,source,changedAt,chain;
  const result=await rehearse(lab,{
    async afterBackup(config){
      oldHead=bytes(config.authority);
      source=(await lab.db.admin.query('SELECT system_identifier FROM pg_control_system()')).rows[0];
      await afterBackup();
      changedAt=Date.now();
    },
    async negative(target,c){
      step('isolate_incomplete_image');
      chain=c;
      // Both failures must leave the empty, newly provisioned cluster fenced.
      async function closed(reason){
        await assert.rejects(restore(target.admin,c),{message:reason});
        const {rows:[row]}=await target.admin.query(`SELECT NOT rolcanlogin AND
          NOT EXISTS(SELECT FROM psina.principals) AND NOT EXISTS(SELECT FROM psina.extension_installations)
          AS closed FROM pg_roles WHERE rolname='psina_app'`);
        assert.ok(row.closed && !existsSync(c.target));
      }
      const checkpoint=join(c.archive,'journal-1.psina');
      renameSync(checkpoint,checkpoint+'.missing');
      try{await closed('journal_gap');}
      finally{renameSync(checkpoint+'.missing',checkpoint);}
      const sealed=bytes(c.authority);
      save(c.authority,oldHead,true);
      try{await closed('unconfirmed_head');}
      finally{save(c.authority,sealed,true);}
    },
    async verify(live){
      step('fence_old_credentials');
      await locked(chain,async({read,consume})=>{
        const {h}=read();
        assert.equal(h.status,'consumed');
        assert.throws(()=>consume(h),{message:'unconfirmed_head'});
      });
      const {rows:[target]}=await live.db.admin.query('SELECT system_identifier FROM pg_control_system()');
      assert.notEqual(source.system_identifier,target.system_identifier);
      const {rows:[proof]}=await live.db.admin.query(`SELECT
        NOT EXISTS(SELECT FROM psina.sessions) AND NOT EXISTS(SELECT FROM psina.oidc_codes)
        AND NOT EXISTS(SELECT FROM psina.oidc_grants WHERE revoked_at IS NULL)
        AND NOT EXISTS(SELECT FROM psina.machine_grants WHERE revoked_at IS NULL) AS fenced,
        (SELECT count(*)::int FROM psina.adapter_streams) AS streams,
        NOT EXISTS(SELECT FROM psina.adapter_streams WHERE last_contact IS NOT NULL
          OR last_sync IS NOT NULL OR last_ack>=sequence) AS awaiting`);
      assert.ok(proof.fenced && proof.streams>0 && proof.awaiting);
      await verify(live);
    }
  });
  assert.ok(result.sameData && result.oldGrantsRevoked && result.backupAt<=changedAt &&
    result.confirmedAt>=changedAt && result.rpoMs>=0 && result.rpoMs<=86400000 &&
    result.rtoMs>=0 && result.rtoMs<=3600000);
  return {rpoMs:result.rpoMs,rtoMs:result.rtoMs,restoreMs:result.restoreMs,newCluster:true,
    gapRejected:true,unsealedBaseRejected:true,checkpointAfterChange:true,headReplayDenied:true,
    sessionsCleared:true,oidcCleared:true,adapterResyncRequired:true};
}

async function main(){
  assert.ok(isAbsolute(temp) && /^[a-f0-9]{40}$/.test(commit));
  const evidence=join(temp,'a22/ops'),kit=join(temp,'m22-kit');
  const packaged=read(join(evidence,'package.json')),previous=read(join(evidence,'restore.json'));
  const server='psina'+(process.platform==='win32'?'.exe':'');
  const target=join(process.env.CARGO_TARGET_DIR||'target','debug',server);
  const binarySha256=digest(join(kit,'delivery/bin',server));
  assert.equal(binarySha256,digest(target));
  assert.ok(packaged.verified && packaged.commit===commit && packaged.os===process.platform &&
    packaged.manifestSha256===digest(join(kit,'extensions/manifest.json')) &&
    packaged.deliverySha256===digest(join(kit,'delivery/manifest.json')) &&
    previous.commit===commit && previous.manifestSha256===packaged.manifestSha256 && previous.unchanged &&
    previous.queue.gapDenied && previous.queue.staleSnapshotDenied && previous.queue.resurrections===0);
  if(previous.core.tested)assert.equal(previous.core.binarySha256,binarySha256);
  const params={step,fresh,restoreIssuer};
  step('registry_setup');
  const registry=await registryRestore(params);
  step('files_setup');
  const files=await filesRestore(params);
  step('evidence');
  assert.ok(registry && files);
  assert.equal(binarySha256,digest(target));
  const report={commit,os:process.platform,node:process.version,binarySha256,
    manifestSha256:packaged.manifestSha256,registry,files,
    queueRehearsalSha256:digest(join(evidence,'restore.json')),queueResurrections:previous.queue.resurrections,
    scope:'separate_synthetic_studios',matrixRestoreTested:false,fullStudioRtoMeasured:false};
  writeFileSync(join(evidence,'registry-restore.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify(report));
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)try{await main();}
catch(err){
  const frames=[...String(err.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,6).map(x=>x[1]+':'+x[2]);
  const reason=/^[a-z_]{2,45}$/.test(err.message)?err.message:undefined;
  const code=/^[A-Z_0-9]{2,40}$/.test(err.code)?err.code:undefined;
  const status=n=>Number.isSafeInteger(n) && n>=100 && n<=599?n:undefined;
  console.error(JSON.stringify({stage,reason,code,frames,actual:status(err.actual),expected:status(err.expected)}));
  process.exitCode=1;
}
