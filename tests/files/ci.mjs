// Never serialize the raw driver exception, HTTP request or credential.
const test=process.argv[2];
if(!['rights','browser','scanner','storage','delivery','install'].includes(test))throw Error('test');
try {
  await import('./'+test+'.mjs');
} catch(error) {
  const numeric=n=>Number.isSafeInteger(n)?n:undefined;
  const frames=[...String(error.stack).matchAll(/([\w-]+\.mjs):(\d+):/g)].slice(0,8).map(x=>x[1]+':'+x[2]);
  const reason=String(error.message).match(/^(?:denied|invalid_request|quota|unavailable|conflict|integrity|invalid_config|too_large)$/)?.[0];
  const http=String(error.message).match(/ \/ (\d{3}) \/ ([a-z_]+)$/);
  console.error(JSON.stringify({test,frames,code:/^[A-Z0-9_]{1,32}$/.test(error.code)?error.code:'FAILED',
    expected:numeric(error.expected),actual:numeric(error.actual),reason:reason||http?.[2],http:http?.[1]}));
  process.exitCode=1;
}
