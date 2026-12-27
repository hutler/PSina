import {withIdentity} from './identity.mjs';
import {withBrowser} from './browser.mjs';
import {withSynapse} from './server.mjs';
import {pilot} from './scenarios.mjs';

try{
  await withIdentity(async ctx=>{
    console.log('PSina M17 installation active');
    await withBrowser(ctx,async browser=>{
      console.log('Chrome '+browser.browserVersion);
      await withSynapse(ctx,browser.element,async server=>{
        console.log('Synapse administrator verified');
        const result=await pilot(ctx,browser,server);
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
