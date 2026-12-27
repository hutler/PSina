// CI supplies jose from the repository lock. Pack only the allowlisted sources.
import {cpSync,readFileSync,mkdirSync,writeFileSync,statSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';

const dest=resolve('target/m22/stage');
mkdirSync(dest,{recursive:true});
const copy=(from,to=from)=>cpSync(from,join(dest,to),{recursive:true,errorOnExist:true,force:false});
for(const f of ['package.json','README.md','API.md','cli.mjs','src','test','contract','example','conformance'])
  copy('sdk/'+f,f);
copy('LICENSE');
for(const f of ['schemas','activity/contract.mjs','activity/journal.mjs','activity/transport.mjs',
  'examples/oidc/client.mjs','examples/adapter/store.mjs','examples/adapter/transport.mjs'])
  copy(f,'vendor/'+f);
const read=f=>JSON.parse(readFileSync(f));
const locked=read('package-lock.json').packages['node_modules/jose'];
const jose=read('node_modules/jose/package.json');
assert.equal(jose.version,locked.version);
assert.equal(jose.version,read('sdk/package.json').dependencies.jose);
assert.equal(jose.license,'MIT');
assert.ok(statSync('node_modules/jose/LICENSE.md').isFile());
copy('node_modules/jose');
writeFileSync(join(dest,'DEPENDENCIES.json'),JSON.stringify({jose:{version:jose.version,
  license:jose.license,integrity:locked.integrity,source:locked.resolved,
  licenseSha256:createHash('sha256').update(readFileSync('node_modules/jose/LICENSE.md')).digest('hex')}},null,2)+'\n');
