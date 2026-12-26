// Run with a trusted Node AFTER independent verification of the signed carrier.
// The result is deliberately insufficient to accept AX.
import {spawnSync} from 'node:child_process';
import {createHash,createPublicKey,verify as verifySignature} from 'node:crypto';
import {chmodSync,cpSync,lstatSync,mkdtempSync,readFileSync,realpathSync,rmSync,writeFileSync} from 'node:fs';
import {request} from 'node:https';
import {tmpdir} from 'node:os';
import {isAbsolute,join,relative,sep} from 'node:path';
import {fileURLToPath} from 'node:url';

const version='1.0.0-rc.1';
const sha=x=>createHash('sha256').update(x).digest('hex');
const read=p=>JSON.parse(readFileSync(p,'utf8'));
const outside=(a,b)=>{ const x=relative(a,b); return x==='..' || x.startsWith('..'+sep) || isAbsolute(x); };
const base={kind:'AX-preflight',independentAcceptance:false,platform:process.platform,version};
let step='arguments';
function need(ok,where=step) { if(!ok){step=where; throw Error();} }
function absolute(path) {
  need(isAbsolute(path) && !lstatSync(path).isSymbolicLink());
  return realpathSync.native(path);
}
function execute(bin,args,cwd) {
  const env={...process.env};
  for(const key of Object.keys(env)) if(/^NODE_(OPTIONS|PATH|EXTRA_CA_CERTS|TLS_REJECT_UNAUTHORIZED)$/i.test(key)) delete env[key];
  return spawnSync(bin,args,{cwd,env,encoding:'utf8',timeout:240000,windowsHide:true});
}

function packageTest([directory,toolkit,publicKeySha256,manifestSha256,...extra]) {
  need(!extra.length && [publicKeySha256,manifestSha256].every(x=>/^[a-f0-9]{64}$/.test(x)));
  const root=absolute(directory),trusted=absolute(toolkit);
  need(outside(root,trusted) && outside(trusted,root));
  const key=join(trusted,'release.spki.der');
  step='trust';
  need(sha(readFileSync(key))===publicKeySha256 && sha(readFileSync(join(root,'manifest.json')))===manifestSha256);
  function verify(dir,reason) {
    const r=execute(process.execPath,[join(trusted,'verify.mjs'),dir,key,version],trusted);
    if(reason) {
      need(r.status===1);
      const e=JSON.parse(r.stderr);
      need(e.verified===false && e.reason===reason);
    } else {
      need(r.status===0);
      const proof=JSON.parse(r.stdout);
      need(proof.verified===true && proof.manifestSha256===manifestSha256 && proof.version===version);
      return proof;
    }
  }
  step='signature';
  const proof=verify(root);
  step='release_index';
  const indexBytes=readFileSync(join(trusted,'index.json'));
  const pub=createPublicKey({type:'spki',format:'der',key:readFileSync(key)});
  need(pub.asymmetricKeyType==='ed25519' &&
    verifySignature(null,indexBytes,pub,readFileSync(join(trusted,'index.sig'))));
  const index=JSON.parse(indexBytes);
  const pkg=index.packages[process.platform==='win32'?'windows-2022':'ubuntu-24.04'];
  need(index.version===version && index.keySha256===publicKeySha256 &&
    pkg.platform===proof.platform && pkg.manifestSha256===manifestSha256 && pkg.files===proof.count);
  step='inventory';
  const files=new Map(read(join(root,'manifest.json')).files.map(f=>[f.path,f.sha256]));
  const ext=process.platform==='win32'?'.exe':'';
  need(pkg.binarySha256===files.get('bin/psina'+ext) && pkg.binarySha256===files.get('bin/psina-server'+ext) &&
    pkg.sbomSha256===files.get('sbom.json'));
  const ax='scripts/ax/preflight.mjs';
  need(files.get(ax)===sha(readFileSync(fileURLToPath(import.meta.url))));
  for(const name of ['verify.mjs','install/main.mjs','install/plan.mjs','install/linux.mjs',
    'install/windows.mjs','install/windows.ps1']) {
    need(files.get('tools/'+name)===sha(readFileSync(join(trusted,name))),'trusted_tools');
  }
  for(const name of ['AX','INSTALL','ACCOUNTS','PORTAL','EXTERNAL','ADAPTER-TLS','ADAPTER-LINKS',
    'RECOVERY','LODE','POTASK','SHNIR','SMELTER']) need(files.has('docs/'+name+'.md'),'instructions');
  const {products,commit,contract}=read(join(root,'products.json'));
  const sbom=read(join(root,'sbom.json'));
  step='bill_of_materials';
  need(/^[a-f0-9]{40}$/.test(commit) && contract===1 && sbom.format==='psina-rc-sbom-v1' &&
    sbom.version===version && sbom.platform===proof.platform && sbom.commit===commit &&
    index.commit===commit && index.run===sbom.run &&
    sbom.psina.source===commit && sbom.psina.profile==='release' &&
    sbom.psina.cargoLockSha256===files.get('Cargo.lock') &&
    sbom.psina.npmLockSha256===files.get('package-lock.json') &&
    JSON.stringify(products)===JSON.stringify(sbom.products));
  const names=['lode','potaskuha','shnir','smelter'];
  need(Array.isArray(products) && products.length===names.length,'products');
  const adapters={};
  for(const name of names) {
    const item=products.find(x=>x.product===name);
    need(item && [item.revision,item.tree].every(s=>/^[0-9a-f]{40}$/.test(s)),'product_revision');
    const path='adapters/'+(name==='potaskuha'?'potask':name)+'/bridge.mjs';
    need(files.has(path) && path===item.adapter+'/bridge.mjs','adapter');
    adapters[name]={revision:item.revision,tree:item.tree,bridgeSha256:files.get(path)};
  }
  step='runtime';
  const node=join(root,'bin',process.platform==='win32'?'node.exe':'node');
  // Resolve only the installed graph, even if a build tree happens to be nearby.
  const runtime=execute(node,['--no-global-search-paths','--input-type=module','--eval',`
    import {pathToFileURL} from 'node:url';
    import {join} from 'node:path';
    const local=pathToFileURL(join(process.cwd(),'node_modules')+'/').href;
    for(const name of ['jose','pg']) if(!import.meta.resolve(name).startsWith(local)) throw Error();
    const {Client}=await import('pg');
    const {jwtVerify}=await import('jose');
    const {DatabaseSync}=await import('node:sqlite');
    if([Client,jwtVerify,DatabaseSync].some(f=>typeof f!=='function')) throw Error();
    for(const name of ['adapter','oidc']) await import('./examples/'+name+'/client.mjs');
    for(const name of ['lode','potask','shnir','smelter']) await import('./adapters/'+name+'/bridge.mjs');
    for(const name of ['backup','diagnostics','operator','recovery','launch','rotation','upgrade'])
      await import('./scripts/operations/'+name+'.mjs');
    console.log(process.version);
  `],root);
  need(runtime.status===0 && /^v24\.\d+\.\d+$/.test(runtime.stdout.trim()) &&
    runtime.stdout.trim()===sbom.node.version && sha(readFileSync(node))===sbom.node.sha256);
  for(const name of ['control','vault']) {
    const file='scripts/ax/'+name+'.mjs';
    need(files.has(file) && execute(node,['--check',file],root).status===0,name);
  }
  step='scratch';
  const parent=realpathSync.native(tmpdir());
  need(outside(root,parent) && outside(trusted,parent));
  const scratch=mkdtempSync(join(parent,'psina-ax-'));
  try {
    const copy=join(scratch,'copy');
    cpSync(root,copy,{recursive:true,errorOnExist:true,force:false});
    const damage=path=>{
      const file=join(copy,path);
      need(lstatSync(file).isFile() && lstatSync(file).nlink===1);
      const bytes=readFileSync(file);
      bytes[0]^=1;
      chmodSync(file,0o600);
      writeFileSync(file,bytes);
    };
    step='damaged_file';
    damage('docs/AX.md');
    verify(copy,'hash_mismatch');
    step='damaged_signature';
    damage('manifest.sig');
    verify(copy,'invalid_signature');
  } finally {
    const original=step;
    step='cleanup';
    rmSync(scratch,{recursive:true,maxRetries:3});
    step=original;
  }
  step='original';
  verify(root);
  return {check:'package',commit,publicKeySha256,manifestSha256,binarySha256:pkg.binarySha256,
    sbomSha256:pkg.sbomSha256,files:proof.count,node:runtime.stdout.trim(),
    adapters,damagedFileRejected:true,damagedSignatureRejected:true,originalValid:true};
}

async function probe([origin,cert,expected,...extra]) {
  need(!extra.length && (!expected || /^[a-f0-9]{64}$/.test(expected)));
  const url=new URL(origin);
  need(url.protocol==='https:' && origin===url.origin);
  const ca=readFileSync(absolute(cert));
  async function get(path) {
    step=path;
    const response=await new Promise((ok,fail)=>{
      const req=request(origin+path,{ca,agent:false,rejectUnauthorized:true,
        signal:AbortSignal.timeout(10000)},ok);
      req.once('error',fail);
      req.end();
    });
    need(response.statusCode===200);
    let text='';
    for await(const data of response.setEncoding('utf8')) {
      text+=data;
      need(text.length<=65536);
    }
    return JSON.parse(text);
  }
  need((await get('/livez')).live===true);
  need((await get('/readyz')).ready===true);
  const d=await get('/.well-known/openid-configuration');
  need(d.issuer===origin && d.jwks_uri===origin+'/oidc/jwks');
  const {keys}=await get('/oidc/jwks');
  need(Array.isArray(keys) && keys.length===1);
  const [key]=keys;
  const bytes=Buffer.from(key.x,'base64url');
  need(bytes.length===32 && key.kty==='OKP' && key.crv==='Ed25519' && key.alg==='EdDSA' &&
    key.use==='sig' && !Object.hasOwn(key,'d') && sha(bytes)===key.kid);
  const identity=sha(JSON.stringify([origin,key.kid]));
  need(!expected || expected===identity,'identity_changed');
  return {check:'public_endpoint',identity,compared:Boolean(expected),live:true,ready:true};
}

try {
  const args=process.argv.slice(2);
  need(process.arch==='x64' && ['linux','win32'].includes(process.platform),'platform');
  const report=args[0]==='probe'?await probe(args.slice(1)):packageTest(args);
  console.log(JSON.stringify({...base,ok:true,...report}));
} catch {
  console.error(JSON.stringify({...base,ok:false,step}));
  process.exitCode=1;
}
