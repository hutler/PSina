import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {withAccounts} from '../../scripts/account-lab.mjs';

export function publisher(lab, publisher_id='acme') {
  const {publicKey, privateKey}=generateKeyPairSync('ed25519');
  const public_key=Buffer.from(publicKey.export({format:'jwk'}).x,'base64url').toString('hex');
  const pin=()=>lab.command('extension-publisher',publisher_id,public_key);
  function envelope(bytes) {
    return {publisher_id,public_key,manifest:bytes.toString('base64url'),
      signature:sign(null,bytes,privateKey).toString('base64url')};
  }
  function stage(data) {
    const file=join(lab.db.root,'package.json');
    writeFileSync(file,JSON.stringify(data),{mode:0o600});
    return lab.command('extension-stage',file).digest;
  }
  return {pin,envelope,stage};
}

export async function testSignatures() {
  await withAccounts(async lab=>{
    const author=publisher(lab),other=publisher(lab);
    const bytes=readFileSync('schemas/extensions/wiki.json');
    const original=author.envelope(bytes);
    assert.throws(()=>author.stage(original));
    author.pin();
    assert.throws(()=>other.pin());
    assert.throws(()=>other.stage(other.envelope(bytes)));
    const wrong=other.envelope(bytes);
    assert.throws(()=>author.stage({...original,signature:wrong.signature}));
    const changed=Buffer.concat([bytes,Buffer.from(' ')]);
    assert.throws(()=>author.stage({...original,manifest:changed.toString('base64url')}));
    assert.throws(()=>author.stage(author.envelope(Buffer.from(bytes.toString().replace('{','{"url":"x",')))));
    assert.throws(()=>author.stage({...original,extra:true}));
    for (const table of ['extension_publishers','extension_staged','extension_admins']) {
      await assert.rejects(lab.db.app.query('SELECT * FROM psina.'+table),{code:'42501'});
    }
    const count=async()=>Number((await lab.db.migrator.query('SELECT count(*) AS n FROM psina.extension_staged')).rows[0].n);
    assert.equal(await count(),0);
    const digest=createHash('sha256').update(bytes).digest('hex');
    assert.equal(author.stage(original),digest);
    assert.equal(author.stage(original),digest);
    assert.throws(()=>author.stage(author.envelope(changed)));
    assert.equal(await count(),1);
    assert.equal((await lab.db.migrator.query('SELECT psina.registry_pristine() AS ok')).rows[0].ok,true);
    console.log(JSON.stringify({test:'T174-publisher',digest,negative:8,stored:1}));
  });
}
