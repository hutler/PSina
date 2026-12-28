// Runtime only. Schema installation, backup and recovery use the distinct
// operator profile and process in maintenance.mjs.
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { isIPv4 } from 'node:net';
import { isAbsolute } from 'node:path';
import { Pool } from 'pg';
import { bytes, privatePath, Refusal } from '../scripts/operations/operator.mjs';
import { createAuthority } from './authority.mjs';
import { scan } from './scan.mjs';
import { startFiles } from './server.mjs';
import { openStore } from './store.mjs';

function need(ok) {
  if (!ok) throw Error('invalid_config');
}
function confidential(path,limit=65536) {
  need(typeof path==='string' && isAbsolute(path));
  privatePath(path);
  return bytes(path,limit);
}
function credential(file) {
  const value=confidential(file,4096).toString('utf8').replace(/\r?\n$/,'');
  need(value && !/[\x00-\x1f\x7f]/.test(value));
  return value;
}
function address(value) {
  const url=new URL(value);
  need(url.protocol==='https:' && url.origin===value && url.port!=='0');
  return url;
}
function configure(path) {
  need(Number(process.versions.node.split('.')[0])>=24);
  const c=JSON.parse(confidential(path));
  const required=['host','origin','issuer','adapterOrigin','installation','project','certFile','keyFile',
    'caFile','adapterCertFile','adapterKeyFile','clientId','clientSecretFile','port','database',
    'passwordFile','root','epochFile'];
  const allowed=new Set([...required,'hours','policy','adapterCaFile']);
  need(required.every(k=>Object.hasOwn(c,k)) && Object.keys(c).every(k=>allowed.has(k)));
  const local=address(c.origin);
  need(isIPv4(c.host) && c.host!=='0.0.0.0' && (!isIPv4(local.hostname) || local.hostname===c.host));
  need(local.hostname!==address(c.issuer).hostname && local.hostname!==address(c.adapterOrigin).hostname);
  need(Number.isInteger(c.port) && c.port>=1 && c.port<=65535 && /^[a-z][a-z0-9_]{0,62}$/.test(c.database));
  need(typeof c.clientId==='string' && /^[A-Za-z0-9_-]{43}$/.test(c.clientId));
  if (c.policy!==undefined) need(c.policy && typeof c.policy==='object' && !Array.isArray(c.policy));
  privatePath(c.root);
  privatePath(c.epochFile);
  const ca=bytes(c.caFile), cert=bytes(c.certFile), key=confidential(c.keyFile);
  const adapterCert=bytes(c.adapterCertFile), adapterKey=confidential(c.adapterKeyFile);
  const leaf=new X509Certificate(cert), adapter=new X509Certificate(adapterCert);
  need(leaf.fingerprint256!==adapter.fingerprint256 && leaf.checkPrivateKey(createPrivateKey(key))
    && adapter.checkPrivateKey(createPrivateKey(adapterKey)));
  need(isIPv4(local.hostname)?leaf.checkIP(local.hostname):leaf.checkHost(local.hostname));
  const clientSecret=credential(c.clientSecretFile);
  need(/^[A-Za-z0-9_-]{43}$/.test(clientSecret));
  const authority=createAuthority({origin:c.adapterOrigin,installation:c.installation,project:c.project,
    cert:adapterCert,key:adapterKey,ca:c.adapterCaFile===undefined?ca:bytes(c.adapterCaFile)});
  return {
    database:{user:'files_app',host:'127.0.0.1',database:c.database,port:c.port,ssl:false,
      password:credential(c.passwordFile),connectionTimeoutMillis:10000,statement_timeout:30000},
    storage:{root:c.root,epochFile:c.epochFile,policy:c.policy,scan},
    web:{origin:c.origin,host:c.host,issuer:c.issuer,clientId:c.clientId,clientSecret,
      project:c.project,hours:c.hours,ca,cert,key,authority}
  };
}

async function main() {
  const [path,mode,...extra]=process.argv.slice(2);
  need(!extra.length && (mode===undefined || mode==='--supervised'));
  const config=configure(path);
  const pool=new Pool(config.database);
  let app,timer,poolErrors=0;
  const report=event=>{
    const {requests,refusals,checks,interrupted,maxCheckMs,lastConfirmed}=app.metrics();
    console.log(JSON.stringify({event,requests,refusals,checks,interrupted,maxCheckMs,lastConfirmed,poolErrors}));
  };
  pool.on('error',()=>{poolErrors++;});
  try {
    const {rows:[role]}=await pool.query(`
      SELECT current_user='files_app' AND NOT has_schema_privilege('files','CREATE')
          AND NOT pg_has_role(current_user,'files_owner','MEMBER') AS restricted`);
    need(role.restricted);
    const store=await openStore({...config.storage,pool});
    app=await startFiles({...config.web,store});
    timer=setInterval(()=>report('metrics'),60000);
    await new Promise(resolve=>{
      process.once('SIGINT',resolve);
      process.once('SIGTERM',resolve);
      if(mode==='--supervised'){
        process.stdin.once('end',resolve);
        process.stdin.once('error',resolve);
        process.stdin.resume();
      }
      report('ready');
    });
  } finally {
    clearInterval(timer);
    if(mode==='--supervised')process.stdin.pause();
    try { await app?.close(); }
    finally { await pool.end(); }
    if(app)report('stopped');
  }
}

try { await main(); }
catch (err) {
  const reason=err instanceof Refusal && ['unsafe_acl','unsafe_path','unsafe_file'].includes(err.message)
    ? err.message : err.message==='invalid_config' ? 'invalid_config' : 'files_start_failed';
  console.error(JSON.stringify({error:'files_start_failed',reason}));
  process.exitCode=1;
}
