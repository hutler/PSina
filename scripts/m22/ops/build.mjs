// Trusted build host only. The test signing keys live in memory for one build.
import {spawnSync} from 'node:child_process';
import {generateKeyPairSync,sign} from 'node:crypto';
import {constants,copyFileSync,existsSync,lstatSync,mkdirSync,mkdtempSync,readFileSync,
  readdirSync,renameSync,rmSync,writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {dirname,isAbsolute,join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {gunzipSync} from 'node:zlib';
import {packageFiles} from '../../package-files.mjs';
import {check,exe,hash,inspect,inventory,json,platform,sdk} from './verify.mjs';

export const root=fileURLToPath(new URL('../../../',import.meta.url));
export const npm=[join(dirname(process.execPath),'node_modules/npm/bin/npm-cli.js'),
  join(dirname(process.execPath),'../lib/node_modules/npm/bin/npm-cli.js')].find(existsSync);
export function copy(from,to){
  check(lstatSync(from).isFile(),'input_file');
  mkdirSync(dirname(to),{recursive:true});
  copyFileSync(from,to,constants.COPYFILE_EXCL);
}
const write=(file,buffer)=>writeFileSync(file,buffer,{flag:'wx',flush:true});
const sha=file=>hash(readFileSync(file));

// Ask npm's own tar reader for *every* member before allowing installation.
// Do not extract data, follow links, or run anything from the package.
async function inspectSdk(file,payload){
  check(npm && lstatSync(file).size<=16*1024**2,'sdk_input');
  gunzipSync(readFileSync(file),{maxOutputLength:64*1024**2});
  const tar=createRequire(npm)('tar');
  const index=spawnSync('git',['ls-files','-z','--','sdk','schemas','activity','examples','LICENSE'],
    {cwd:root,windowsHide:true,encoding:'utf8'});
  check(index.status===0,'sdk_sources');
  const tracked=new Set(index.stdout.split('\0'));
  const records=[];
  await tar.list({file,strict:true,onReadEntry(entry){
    const row={path:entry.path,type:entry.type,size:entry.size,chunks:[]};
    records.push(row);
    entry.on('data',chunk=>row.chunks.push(chunk));
  }});
  check(records.length>0 && records.length<4096,'sdk_members');
  const seen=new Set(),files=[];
  let meta;
  for(const entry of records){
    check(entry.type==='File' && entry.path.startsWith('package/'),'sdk_member');
    const name=entry.path.slice(8),data=Buffer.concat(entry.chunks);
    check(entry.size===data.length && !seen.has(name.toLowerCase()),'sdk_member');
    check(/^(?:package\.json|README\.md|API\.md|cli\.mjs|LICENSE|DEPENDENCIES\.json|(?:src|test|contract|example|conformance|vendor|node_modules\/jose)\/.+)$/.test(name),
      'sdk_layout');
    seen.add(name.toLowerCase());
    files.push(inspect(name,data));
    if(name.startsWith('node_modules/')){
      check(name.startsWith('node_modules/jose/') && sha(join(payload,name))===hash(data),'sdk_dependency');
    }else if(name==='DEPENDENCIES.json'){
      const {jose}=JSON.parse(data),lock=json(join(root,'package-lock.json')).packages['node_modules/jose'];
      check(jose.integrity===lock.integrity && jose.version===lock.version && jose.license===lock.license &&
        jose.source===lock.resolved && jose.licenseSha256===sha(join(payload,'node_modules/jose/LICENSE.md')),
        'sdk_dependency');
    }else{
      const source=name==='LICENSE'?name:name.startsWith('vendor/')?name.slice(7):'sdk/'+name;
      check(tracked.has(source) && sha(join(root,source))===hash(data),'sdk_sources');
      if(name==='package.json')meta=JSON.parse(data);
    }
  }
  const bundled=meta?.bundledDependencies??meta?.bundleDependencies;
  for(const name of ['README.md','API.md','LICENSE','DEPENDENCIES.json','cli.mjs','src/index.mjs',
    'contract/verify.mjs','conformance/run.mjs','example/wiki.mjs','example/server.mjs','node_modules/jose/LICENSE.md']){
    check(files.some(f=>f.path===name && f.size>0),'sdk_incomplete');
  }
  check(meta?.name==='@psina/extensions' && meta.version==='1.0.0' && meta.license==='MIT' &&
    Object.keys(meta.dependencies).join()==='jose' && meta.dependencies.jose==='6.3.1' &&
    Array.isArray(bundled) && bundled.join()==='jose' && seen.has('node_modules/jose/package.json') &&
    !Object.keys(meta.scripts??{}).some(s=>['preinstall','postinstall','install'].includes(s)),'sdk_profile');
  return {name:meta.name,version:meta.version,license:meta.license,bundled:meta.dependencies,sha256:sha(file),files};
}

function external(){
  const {products}=json(join(root,'scripts/rc/products.json'));
  check(products.map(p=>p.product).sort().join()==='lode,potaskuha,shnir,smelter' &&
    products.every(p=>p.version && /^[a-f0-9]{40}$/.test(p.revision) && /^[a-f0-9]{40}$/.test(p.tree)),
    'product_matrix');
  const synapse=json(join(root,'tests/messenger/wheels.json')).find(p=>p.package==='matrix-synapse');
  check(synapse?.version==='1.167.1' && synapse.sha256==='3d7afd2cd64990e86aac6c26b1f4619a721192801725cf7bf0389ef0ed9a23b3',
    'messenger_matrix');
  return [...products.map(({product,version,repository,revision,tree})=>({product,version,repository,revision,tree})),
    {product:'synapse',...synapse},
    {product:'element-web',version:'1.12.38',
      url:'https://github.com/element-hq/element-web/releases/download/v1.12.38/element-v1.12.38.tar.gz',
      sha256:'ecd24924da6c39a4d2bd73ec8855f710306435bb578705976fb8e8c8071e133c'}];
}

const modules=[
  'workspace/server.mjs','workspace/summary.mjs','workspace/public/index.html','workspace/public/workspace.css',
  'workspace/public/workspace.js','activity/contract.mjs','activity/journal.mjs','activity/portal.mjs',
  'activity/runtime.mjs','activity/transport.mjs','activity/products/index.mjs','activity/products/source.mjs',
  'activity/products/postgres.mjs','activity/products/sqlite.mjs','adapters/lode/work.mjs','adapters/lode/bridge.mjs',
  'messenger/front.mjs','messenger/operator.mjs','messenger/probe.mjs','messenger/profile.mjs',
  'scripts/operations/backup.mjs','scripts/operations/recovery.mjs','scripts/operations/upgrade.mjs',
  'scripts/operations/launch.mjs','scripts/operations/rotation.mjs','scripts/operations/diagnostics.mjs',
  'docs/EXTENSIONS-OPERATIONS.md','docs/WORKSPACE.md','docs/ACTIVITY.md','docs/ACTIVITY-STORAGE.md',
  'docs/ACTIVITY-UI.md','docs/ACTIVITY-PRODUCTS.md','docs/MESSENGER.md','docs/MESSENGER-OPERATIONS.md',
  'docs/RECOVERY.md','docs/OPERATIONS.md','docs/BUNDLE.md','docs/INSTALL.md',
  'schemas/extensions/activity.schema.json','schemas/extensions/activity.examples.json',
  'schemas/extensions/messenger.json','schemas/extensions/login.json','schemas/extensions/wiki.json',
];
async function stage(dir,commit){
  const child=spawnSync(process.execPath,[join(root,'scripts/bundle/build.mjs'),dir],
    {cwd:root,windowsHide:true,encoding:'utf8',timeout:300000});
  check(child.status===0,'core_build');
  const core=JSON.parse(child.stdout);
  check(core.verified && core.platform===platform && core.version==='1.0.0-rc.1','core_build');
  const delivery=join(dir,'delivery'),trusted=join(dir,'trusted'),ext=join(dir,'extensions');
  const payload=join(ext,'payload');
  packageFiles(payload);
  for(const name of modules)copy(join(root,name),join(payload,name));
  const license=[join(dirname(process.execPath),'LICENSE'),join(dirname(process.execPath),'..','LICENSE')].find(existsSync);
  check(license,'node_license_required');
  copy(license,join(payload,'licenses/Node.txt'));
  copy(process.execPath,join(payload,'bin/node'+exe));
  copy(join(root,'target/m22',sdk),join(payload,sdk));
  const archive=await inspectSdk(join(payload,sdk),payload);
  const {runtime,checker}=json(join(payload,'inventory.json'));
  const sbom={format:'psina-extensions-sbom-v1',platform,commit,publicationApproved:false,
    deliverySha256:core.manifestSha256,coreSbomSha256:sha(join(delivery,'sbom.json')),
    coreVerifierSha256:sha(join(trusted,'verify.mjs')),
    node:{version:process.version,license:'licenses/Node.txt',sha256:sha(process.execPath)},
    runtime,checker,sdk:archive,products:external(),modules:{project:'PSina',license:'MIT',source:commit,paths:modules},
    coverage:['Core dependency graph, PostgreSQL and native exceptions are recorded in delivery/sbom.json.',
      'SDK bundled jose is checked against the runtime from the lock file.',
      'Product servers and clients are external. Versions are required inputs, not evidence of deployment.',
      'Internal rehearsal only. Native versions, redistribution rights and notices require separate review.']};
  write(join(payload,'sbom.json'),JSON.stringify(sbom,null,2)+'\n');
  const manifest=Buffer.from(JSON.stringify({format:'psina-extensions-lab-v1',platform,commit,version:'1.0.0',
    core:core.version,deliverySha256:core.manifestSha256,deliveryKeySha256:core.publicKeySha256,
    publicationApproved:false,files:inventory(payload)}));
  const pair=generateKeyPairSync('ed25519');
  write(join(trusted,'extensions.spki.der'),pair.publicKey.export({type:'spki',format:'der'}));
  copy(join(root,'scripts/m22/ops/verify.mjs'),join(trusted,'extensions-verify.mjs'));
  write(join(ext,'manifest.json'),manifest);
  write(join(ext,'manifest.sig'),sign(null,manifest,pair.privateKey));
  const verified=spawnSync(process.execPath,[join(trusted,'extensions-verify.mjs'),delivery,ext,commit],
    {encoding:'utf8',windowsHide:true,timeout:240000});
  check(verified.status===0,'self_verification');
  return JSON.parse(verified.stdout);
}

export async function build(destination){
  const commit=process.env.GITHUB_SHA;
  check(isAbsolute(destination) && !existsSync(destination) && /^[a-f0-9]{40}$/.test(commit) &&
    process.versions.node.startsWith('24.') && process.arch==='x64','invalid_build');
  const head=spawnSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8',windowsHide:true});
  const status=spawnSync('git',['diff','--quiet','HEAD','--'],{cwd:root,windowsHide:true});
  check(head.status===0 && head.stdout.trim()===commit && status.status===0,'dirty_checkout');
  const temp=mkdtempSync(join(dirname(destination),'m22-build-'));
  try{
    const result=await stage(temp,commit);
    renameSync(temp,destination);
    return result;
  }catch(e){
    rmSync(temp,{recursive:true,force:true,maxRetries:5,retryDelay:200});
    throw e;
  }
}
if(process.argv[1] && pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
  try{console.log(JSON.stringify(await build(process.argv[2])));}
  catch{console.error('{"built":false}');process.exitCode=1;}
}
