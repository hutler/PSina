import {withIdentity} from './identity.mjs';
import {withBrowser} from './browser.mjs';
import {withSynapse} from './server.mjs';

try{
  await withIdentity(async ctx=>{
    console.log('PSina M17 installation active');
    await withBrowser(ctx,async browser=>{
      console.log('Chrome '+browser.browserVersion);
      await withSynapse(ctx,browser.element,async ({base,admin})=>{
        console.log('Synapse administrator verified');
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
