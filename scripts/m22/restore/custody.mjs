// Run immediately after scripts/m22/restore/rehearsal.mjs in the same job.
// A22.5 evidence, never an acceptance decision. Export only this JSON and
// the earlier sanitized T226 reports. Do not retain the witness data.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {sha} from '../../operations/operator.mjs';
import {exerciseCustody} from './chain.mjs';

const {RUNNER_TEMP:temp,GITHUB_SHA:commit}=process.env;
const hash=file=>sha(readFileSync(file));
const json=file=>JSON.parse(readFileSync(file));
let stage='custody_inputs';

function timing(sample){
  const {rpoMs,rtoMs}=sample;
  assert.ok(Number.isSafeInteger(rpoMs) && rpoMs>=0 && rpoMs<=86400000);
  assert.ok(Number.isSafeInteger(rtoMs) && rtoMs>=0 && rtoMs<=3600000);
  return {rpoMs,rtoMs};
}

async function collect(){
  assert.ok(isAbsolute(temp) && /^[a-f0-9]{40}$/.test(commit));
  const evidence=join(temp,'a22/ops'),kit=join(temp,'m22-kit');
  const reports=['package.json','registry-restore.json','restore.json'];
  const inputs=()=>Object.fromEntries(reports.map(name=>[name,hash(join(evidence,name))]));
  const inputSha256=inputs();
  const [pkg,registryReport,restore]=reports.map(name=>json(join(evidence,name)));
  const {registry,files}=registryReport;
  const {core,queue,journal}=restore;
  const binary='psina'+(process.platform==='win32'?'.exe':'');
  const local=join(process.env.CARGO_TARGET_DIR||'target','debug',binary);
  const delivery=join(kit,'delivery'),ext=join(kit,'extensions');
  const binarySha256=hash(local),manifestSha256=hash(join(ext,'manifest.json'));
  const coreManifest=json(join(delivery,'manifest.json')),manifest=json(join(ext,'manifest.json'));
  assert.ok(pkg.verified && pkg.os===process.platform && registryReport.os===process.platform &&
    pkg.platform===restore.platform && manifest.platform===pkg.platform && manifest.commit===commit &&
    [pkg,registryReport,restore].every(r=>r.commit===commit && r.manifestSha256===manifestSha256));
  assert.ok(pkg.deliverySha256===hash(join(delivery,'manifest.json')) &&
    manifest.deliverySha256===pkg.deliverySha256 && hash(join(delivery,'bin',binary))===binarySha256 &&
    coreManifest.files.find(f=>f.path==='bin/'+binary)?.sha256===binarySha256 &&
    registryReport.binarySha256===binarySha256 && restore.unchanged && core.binarySha256===binarySha256);
  for(const name of ['backup','launch','recovery','operator']){
    const path='scripts/operations/'+name+'.mjs';
    const signed=manifest.files.find(f=>f.path===path)?.sha256;
    assert.ok(signed && signed===hash(path) && signed===hash(join(ext,'payload',path)));
  }
  assert.ok(registryReport.queueRehearsalSha256===inputSha256['restore.json'] &&
    registryReport.queueResurrections===0 && registryReport.scope==='separate_synthetic_studios');
  assert.ok(core.tested && core.oldSessionsDenied && core.oldGrantsDenied && core.blockedAccountDenied &&
    core.gapIsolated && core.updated && core.downgradeDenied);
  assert.deepEqual(core.rollback,['migration','binary']);
  for(const r of [registry,files]){
    assert.ok(r.newCluster && r.gapRejected && r.unsealedBaseRejected && r.checkpointAfterChange &&
      r.headReplayDenied && r.sessionsCleared && r.oidcCleared && r.adapterResyncRequired);
  }
  assert.ok(registry.installations===3 && registry.registryMatched && registry.receipts.complete &&
    registry.receipts.personal+registry.receipts.registry===registry.receipts.queued &&
    registry.pausedPreserved && registry.oldAdminDenied && registry.deferredJumpDenied &&
    registry.blockedLoginDenied && registry.staleAcksDenied===2 && registry.revokedRights===0 &&
    registry.layoutReplayedOnce && registry.northPreserved);
  assert.ok(files.issuerAndFiles && files.separateDatabases && files.oldTransfersFenced===3 &&
    files.fileEpoch===2 && files.readBeforeReconcileDenied && files.withdrawalPreserved &&
    files.removedMemberDenied && files.oldKeyDenied && files.deniedBytes===0 &&
    files.rangeDenied && files.reissuedBytesMatched);
  assert.ok(journal.generationFence && journal.gapRecovered && journal.duplicates===0 &&
    journal.resurrections===0 && queue.snapshotBeforeRevoke && queue.gapDenied &&
    queue.staleSnapshotDenied && queue.receiptRetried && queue.resurrections===0 &&
    queue.restored===1 && queue.queued===2);
  const measurements={core:timing(core),registry:timing(registry),files:timing(files)};
  const custody=await exerciseCustody(binarySha256,name=>{stage=name;});
  stage='custody_summary';
  assert.deepEqual(inputs(),inputSha256);
  assert.equal(hash(local),binarySha256);
  assert.equal(hash(join(ext,'manifest.json')),manifestSha256);
  const summary={schema:1,criterion:'A22.5',commit,os:process.platform,node:process.version,
    manifestSha256,binarySha256,inputSha256,measurements,custody,
    registry:{installations:registry.installations,receipts:registry.receipts,
      staleAcksDenied:registry.staleAcksDenied,liveRightsAfterRevoke:registry.revokedRights},
    files:{oldTransfersFenced:files.oldTransfersFenced,deniedBytes:files.deniedBytes,
      withdrawalPreserved:files.withdrawalPreserved,reissuedBytesMatched:files.reissuedBytesMatched},
    events:{queued:queue.queued,restored:queue.restored,resurrections:queue.resurrections,
      generationFence:journal.generationFence,receiptRetried:queue.receiptRetried},
    scope:{topology:'separate_synthetic_studios',separateProcess:true,
      independentHost:false,independentAccount:false,externalCustodian:false,
      operatorPinsReceiptInMemory:true,matrixRestoreTested:false,fullStudioRtoMeasured:false},
    approval:false};
  writeFileSync(join(evidence,'custody.json'),JSON.stringify(summary,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify({criterion:summary.criterion,os:summary.os,commit,
    measurements,rounds:custody.rounds,scope:summary.scope,approval:false}));
}

try{await collect();}
catch(error){
  const code=/^[A-Z_0-9]{2,40}$/.test(error.code)?error.code:undefined;
  const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,6).map(x=>x[1]+':'+x[2]);
  console.error(JSON.stringify({stage,code,frames}));
  process.exitCode=1;
}
