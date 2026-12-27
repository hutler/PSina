import {withIdentity} from './identity.mjs';
import {withBrowser} from './browser.mjs';
import {withSynapse} from './server.mjs';
import {pilot} from './scenarios.mjs';
import {writeFileSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {join} from 'node:path';

const digest=path=>createHash('sha256').update(readFileSync(path)).digest('hex');

try{
  await withIdentity(async ctx=>{
    console.log('PSina M17 installation active');
    await withBrowser(ctx,async browser=>{
      console.log('Chrome '+browser.browserVersion);
      await withSynapse(ctx,browser.element,async server=>{
        console.log('Synapse administrator verified');
        const result=await pilot(ctx,browser,server);
        const wheels=JSON.parse(readFileSync('tests/messenger/wheels.json'));
        const evidence={commit:process.env.GITHUB_SHA,run:process.env.GITHUB_RUN_ID,
          os:process.platform,node:process.version,utc:new Date().toISOString(),
          psina:digest('target/debug/psina'+(process.platform==='win32'?'.exe':'')),
          server:{name:'Synapse',version:'1.167.1',sha256:wheels.find(w=>w.package==='matrix-synapse').sha256,
            host:process.platform==='win32'?'Linux 6.12.117 Debian 13 / QEMU TCG':'Ubuntu 24.04',packages:digest('tests/messenger/wheels.json')},
          client:{name:'Element Web',version:'1.12.38',sha256:digest(join(process.env.RUNNER_TEMP,'element.tar.gz'))},
          ...result};
        writeFileSync(join(process.env.RUNNER_TEMP,'a21','report.json'),JSON.stringify(evidence,null,2)+'\n',{flag:'wx'});
        console.log(JSON.stringify(result));
      });
    });
  });
}catch(error){
  const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,12).map(m=>m[1]+':'+m[2]);
  const reason=/^(element_[a-z_]+|synapse_[a-z_]+|matrix_\d+|conflict|denied)$/.test(error.message)?error.message:'failed';
  const n=v=>Number.isSafeInteger(v)?v:undefined;
  console.error(JSON.stringify({reason,frames,actual:n(error.actual),expected:n(error.expected)}));
  process.exitCode=1;
}
