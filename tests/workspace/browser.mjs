// A18. Never print raw browser or driver exceptions, console output, URLs
// or traces. Only synthetic screenshots and the reviewed JSON are retained.
import {withWorkspace,independent} from './lab.mjs';
import {withBrowser,keyboard,signIn} from './ui.mjs';
import {contextChange,expand,faults,layout,matrix,pause} from './journeys.mjs';
import {wizard} from './wizard.mjs';

let stage='setup';
try {
  await withWorkspace(async ctx=>withBrowser(ctx,async browser=>{
    const report={};
    for(const journey of [matrix,expand,layout,contextChange,faults,pause]){
      stage=journey.name;
      await ctx.first.sync();
      await ctx.second.sync();
      report[stage]=await journey(ctx,browser)??true;
    }
    stage='wizard';
    report.wizard=await wizard(ctx,browser);
    stage='portal_offline';
    await independent(ctx);
    report.offline={productLogin:true,approval:true,revocation:true,emergencyMfa:true};
    stage='keyboard';
    const {page,close}=await browser.session();
    try {
      await signIn(ctx,page,ctx.people.lead);
      await keyboard(page,browser.photo,1440);
      await keyboard(page,browser.photo,360);
      await keyboard(page,browser.photo,1440,2);
      report.keyboard={widths:[360,1440],cssZoomPercent:200,focusVisible:true,focusRestored:true};
    } finally {await close();}
    return report;
  }));
} catch(e) {
  const frames=[...String(e.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,6).map(x=>x[1]+':'+x[2]);
  const numeric=n=>Number.isSafeInteger(n) && n>=0 && n<=599?n:undefined;
  const code=/^[A-Z0-9_]{1,32}$/.test(e.code)?e.code:'FAILED';
  const status=e.message?.match(/ \/ (\d{3}) \/ ([a-z_]+)$/);
  console.error(JSON.stringify({test:'T186',stage,code,frames,
    actual:numeric(e.actual),expected:numeric(e.expected),http:status?.[1],reason:status?.[2]}));
  process.exitCode=1;
}
