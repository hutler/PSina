import {join} from 'node:path';
import {check,guarded} from './common.mjs';
import {serve} from './serve.mjs';
import {generate} from './generate.mjs';
import {evaluate} from './evaluate.mjs';

await guarded(async()=>{
  check(process.env.RUNNER_TEMP,'runner_temp_required');
  const mode=process.argv[2]==='--hosted'?'hosted':'smoke';
  check(process.argv.length===(mode==='hosted'?3:2),'wrong_profile');
  const out=join(process.env.RUNNER_TEMP,'load-'+mode);
  await serve({mode,out},generate);
  await evaluate(out,out,join(out,'report.json'));
});
