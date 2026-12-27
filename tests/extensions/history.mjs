import {createHash} from 'node:crypto';
import {readdirSync, readFileSync} from 'node:fs';
import assert from 'node:assert/strict';

// Fingerprint of the 6d813f7 ledger sources, independent of host checkout EOL.
const hash = createHash('sha256');
const files = readdirSync('migrations').filter(x => /^\d{3}_.*\.sql$/.test(x)).sort();
assert.ok(files.length >= 37);
for (const [i,file] of files.entries()) {
  assert.equal(Number(file.slice(0,3)),i+1);
  if(i<37)hash.update(file+'\n').update(readFileSync('migrations/'+file,'utf8').replaceAll('\r\n','\n'));
}
assert.equal(hash.digest('hex'),'11d171a514f5dd9bc30781daa2de7c407becb38e70463860f27cf86b6976a995');
console.log('T171 ledger 001–037 unchanged');
