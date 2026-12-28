// Trusted bootstrap, Node.js 24 x64. No imports from the medium or npm.
import {spawnSync} from 'node:child_process';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {lstatSync,readFileSync,readdirSync,realpathSync} from 'node:fs';
import {dirname,isAbsolute,join,relative,resolve,sep} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';

export const sdk='psina-extensions-1.0.0.tgz';
export const platform=process.platform==='linux'?'linux-x64':'windows-x64';
export const exe=process.platform==='win32'?'.exe':'';
export const hash=data=>createHash('sha256').update(data).digest('hex');
export const json=file=>JSON.parse(readFileSync(file,'utf8'));
class Rejected extends Error {}
export function check(value,code='invalid_kit'){if(!value)throw new Rejected(code);}
const sha=/^[a-f0-9]{64}$/;
function regular(file,max){
  const s=lstatSync(file);
  check(s.isFile() && s.nlink===1 && s.size<=max,'invalid_file');
  return readFileSync(file);
}
export function safeName(path){
  const parts=path.split('/');
  check(parts.length<=22 && parts.every(p=>p && !p.startsWith('.') && !/[. ]$/.test(p) &&
    !/[\x00-\x1f<>:"\\|?*]/.test(p) && !/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(p)),
    'invalid_path');
  check(!/\.(?:pem|pfx|p12|key|pk8|der|sqlite|sqlite3|db|env|log|bak)$/i.test(path),'private_file');
}
export function inspect(path,bytes){
  safeName(path);
  const digest=hash(bytes);
  // Pinned jose uses a literal PEM header to validate the input to importPKCS8.
  const parser=path==='node_modules/jose/dist/webapi/key/import.js' &&
    digest==='bc81b4854abd43d638b341c62218868da86db74f806e0975b4faeabc1870a4bd';
  check(parser || !/-----BEGIN (?:[A-Z0-9 ]{1,40} )?PRIVATE KEY-----/.test(bytes.toString('latin1')),
    'private_key');
  return {path,size:bytes.length,sha256:digest};
}
export function inventory(dir){
  const rows=[];
  function walk(path,prefix){
    const names=readdirSync(path).sort();
    check(names.length>0 && new Set(names.map(n=>n.toLowerCase())).size===names.length,'invalid_tree');
    for(const name of names){
      const file=join(path,name),id=prefix+name;
      safeName(id);
      if(lstatSync(file).isDirectory())walk(file,id+'/');
      else rows.push(inspect(id,regular(file,256*1024**2)));
    }
  }
  check(lstatSync(dir).isDirectory(),'invalid_tree');
  walk(dir,'');
  return rows;
}
function outside(dir,toolkit){
  const rel=relative(realpathSync.native(dir),realpathSync.native(toolkit));
  return rel.startsWith('..'+sep) || isAbsolute(rel);
}

function preflight(delivery,extensions,commit){
  check(process.arch==='x64' && ['linux','win32'].includes(process.platform) &&
    process.versions.node.startsWith('24.'),'unsupported_platform');
  const toolkit=dirname(fileURLToPath(import.meta.url));
  for(const dir of [delivery,extensions]){
    check(isAbsolute(dir) && lstatSync(dir).isDirectory() && outside(dir,toolkit),'unsafe_location');
  }
  check(readdirSync(extensions).sort().join(',')==='manifest.json,manifest.sig,payload','invalid_layout');
  const der=regular(join(toolkit,'extensions.spki.der'),1024);
  const key=createPublicKey({type:'spki',format:'der',key:der});
  const data=regular(join(extensions,'manifest.json'),4*1024**2);
  const signature=regular(join(extensions,'manifest.sig'),64);
  check(key.asymmetricKeyType==='ed25519' && key.export({type:'spki',format:'der'}).equals(der) &&
    signature.length===64 && verify(null,data,key,signature),'signature');
  const m=JSON.parse(data);
  check(data.equals(Buffer.from(JSON.stringify(m))) && m.format==='psina-extensions-lab-v1' &&
    m.core==='1.0.0-rc.1' && m.version==='1.0.0' && m.platform===platform && m.publicationApproved===false &&
    /^[a-f0-9]{40}$/.test(commit) && m.commit===commit && sha.test(m.deliverySha256),'wrong_release');
  const payload=join(extensions,'payload');
  const files=inventory(payload);
  check(JSON.stringify(files)===JSON.stringify(m.files),'content');
  const map=new Map(files.map(f=>[f.path,f.sha256]));
  for(const file of ['sbom.json','inventory.json',sdk,'docs/EXTENSIONS-OPERATIONS.md','files/start.mjs',
    'activity/journal.mjs','workspace/server.mjs','messenger/operator.mjs','bin/node'+exe,'licenses/Node.txt',
    'scripts/operations/recovery.mjs','scripts/operations/upgrade.mjs','LICENSE']){
    check(map.has(file),'incomplete');
  }
  const sbom=json(join(payload,'sbom.json'));
  check(sbom.format==='psina-extensions-sbom-v1' && sbom.commit===commit && sbom.platform===platform &&
    sbom.sdk.name==='@psina/extensions' && sbom.sdk.version===m.version && sbom.sdk.sha256===map.get(sdk) &&
    sbom.node.sha256===map.get('bin/node'+exe) && sbom.deliverySha256===m.deliverySha256 &&
    sbom.publicationApproved===false && sbom.products.length===6 &&
    sbom.products.every(p=>p.version && (p.repository || p.url)),'invalid_sbom');
  const inv=json(join(payload,'inventory.json'));
  check(inv.service==='studio.files' && inv.files.every(f=>map.get(f.path)===f.sha256) &&
    JSON.stringify(inv.runtime)===JSON.stringify(sbom.runtime) &&
    JSON.stringify(inv.checker)===JSON.stringify(sbom.checker) &&
    [...inv.checker.installed,...inv.runtime.installed].every(p=>p.version && p.license && p.integrity),
    'files_inventory');

  // Use only the independently delivered verifier and public keys. Hash pins
  // bind this exact core to the extension kit, even for equal version strings.
  const trust=join(toolkit,'release.spki.der');
  check(m.deliveryKeySha256===hash(regular(trust,1024)) &&
    sbom.coreVerifierSha256===hash(regular(join(toolkit,'verify.mjs'),1024**2)) &&
    m.deliverySha256===hash(regular(join(delivery,'manifest.json'),4*1024**2)),'core_mismatch');
  const result=spawnSync(process.execPath,[join(toolkit,'verify.mjs'),delivery,trust,m.core],
    {windowsHide:true,encoding:'utf8',timeout:180000});
  check(result.status===0,'core_verification');
  const core=JSON.parse(result.stdout);
  check(core.verified && core.manifestSha256===m.deliverySha256 &&
    sbom.coreSbomSha256===hash(regular(join(delivery,'sbom.json'),16*1024**2)),'core_mismatch');
  for(const name of ['main.mjs','plan.mjs','linux.mjs','windows.mjs','windows.ps1']){
    check(hash(regular(join(toolkit,'install',name),1024**2))===
      hash(regular(join(delivery,'tools/install',name),1024**2)),'installer_mismatch');
  }
  return {verified:true,platform,commit,version:m.version,deliverySha256:m.deliverySha256,
    manifestSha256:hash(data),keySha256:hash(der),deliveryKeySha256:m.deliveryKeySha256,
    verifierSha256:hash(regular(fileURLToPath(import.meta.url),1024**2)),
    sbomSha256:map.get('sbom.json'),sdkSha256:map.get(sdk),coreFiles:core.count,extensionFiles:files.length,
    publicationApproved:false};
}
if(process.argv[1] && pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
  try{
    check(process.argv.length===5,'usage');
    console.log(JSON.stringify(preflight(...process.argv.slice(2))));
  }catch(error){
    console.error(JSON.stringify({verified:false,reason:error instanceof Rejected?error.message:'invalid_kit'}));
    process.exitCode=1;
  }
}
