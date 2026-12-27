import assert from 'node:assert/strict';
import {scan,createScanner} from '../../files/scan.mjs';
import {jpeg,png,makePDF,largePNG} from './fixtures.mjs';
import {writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';

const pdf=await makePDF();
const bad=Buffer.from(png);
bad[30]^=1;
const cases=[
  [png,'image/png','ready'],[jpeg,'image/jpeg','ready'],[pdf,'application/pdf','ready'],
  [largePNG(),'image/png','ready'],[bad,'image/png','rejected'],
  [jpeg,'image/png','rejected'],[jpeg.subarray(0,-2),'image/jpeg','rejected'],
  [Buffer.concat([png,Buffer.from('trailing')]),'image/png','rejected'],
  [await makePDF(true),'application/pdf','rejected'],[pdf.subarray(0,-8),'application/pdf','rejected']
];
for(const [data,type,expected] of cases){
  const verdict=await scan(data,type);
  assert.equal(verdict,expected,type+' '+data.length);
}
await assert.rejects(createScanner({timeout:1})(png,'image/png'),/unavailable/);
const dir=join(process.env.RUNNER_TEMP,'a19');
mkdirSync(dir,{recursive:true});
const result={commit:process.env.GITHUB_SHA,os:process.platform,node:process.version,
  accepted:4,rejected:6,isolatedTimeout:true,limit:25*1024**2};
writeFileSync(join(dir,'scanner.json'),JSON.stringify(result));
console.log(result);
