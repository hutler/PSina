// Public CI transports omit the native DB. On the preparation machine only,
// add the archive pinned by the source lockfile, before offline verification.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {cpSync,copyFileSync,existsSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,basename} from 'node:path';
import {execFileSync} from 'node:child_process';
import {setTimeout as delay} from 'node:timers/promises';

export async function materialize(delivery,platform) {
  assert.ok(['linux-x64','windows-x64'].includes(platform));
  const pkg='node_modules/@embedded-postgres/'+platform;
  const pin=JSON.parse(readFileSync(new URL('../../package-lock.json',import.meta.url))).packages[pkg];
  assert.ok(pin.integrity.startsWith('sha512-') && pin.resolved.startsWith('https://registry.npmjs.org/@embedded-postgres/'));
  const pg=join(delivery,'postgres');
  assert.ok(!existsSync(pg));
  const work=mkdtempSync(join(tmpdir(),'psina-medium-'));
  try{
    let source=join(pkg,'native');
    if(!existsSync(source)){
      let bytes;
      for(let n=0;n<3;n++){
        try{
          const r=await fetch(pin.resolved,{redirect:'error',signal:AbortSignal.timeout(120000)});
          if(!r.ok)throw Error('registry_unavailable');
          bytes=Buffer.from(await r.arrayBuffer());
          break;
        }catch(e){if(n===2)throw e;await delay(2000)}
      }
      assert.equal('sha512-'+createHash('sha512').update(bytes).digest('base64'),pin.integrity);
      writeFileSync(join(work,'vendor.tgz'),bytes,{flag:'wx'});
      execFileSync('tar',['-xzf','vendor.tgz','package/native'],{cwd:work,windowsHide:true});
      source=join(work,'package','native');
    }
    for(const dir of ['bin','lib','share'])cpSync(join(source,dir),join(pg,dir),{recursive:true,force:false,errorOnExist:true});
    for(const {source:from,target} of JSON.parse(readFileSync(join(source,'pg-symlinks.json')))){
      for(const path of [from,target])assert.match(path,/^native\/lib\/lib[a-z0-9_+-]+\.so(\.\d+)*$/i);
      copyFileSync(join(pg,'lib',basename(from)),join(pg,'lib',basename(target)));
    }
  }finally{rmSync(work,{recursive:true,force:true,maxRetries:5,retryDelay:200})}
}
