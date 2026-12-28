import {connect} from './stdio.mjs';
import {profiles,run} from './run.mjs';

let report={schema_major:1,ok:false,error:'invalid_arguments'};
let child;
try{
  const argv=process.argv.slice(2),split=argv.indexOf('--');
  const valid=list=>list.length && list.every(p=>profiles.includes(p)) && new Set(list).size===list.length;
  const declared=argv[1]?.split(',')??[];
  const required=split===4?argv[3].split(','):declared;
  if(argv[0]!=='--profiles' || !(split===2 || (split===4 && argv[2]==='--required')) ||
    !valid(declared) || !valid(required) || !argv[split+1])throw Error();
  child=connect(argv.slice(split+1));
  report=await run({declared,required,invoke:child.invoke});
}catch{
  if(child)report={schema_major:1,ok:false,error:'transport'};
}finally{
  if(child && !await child.close()){
    report.ok=false;
    report.error='transport';
  }
}
console.log(JSON.stringify(report));
process.exitCode=report.ok?0:report.error?2:1;
