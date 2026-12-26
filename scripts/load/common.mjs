import {createHash} from 'node:crypto';
import {readFileSync,openSync,closeSync,writeSync,fsyncSync,writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

export const profiles=Object.freeze({
  smoke:{warmup:2,duration:10,decisions:10,logins:2,rotate:4},
  hosted:{warmup:300,duration:1800,decisions:50,logins:5,rotate:15},
  main:{warmup:300,duration:1800,decisions:50,logins:5,rotate:15},
  soak:{warmup:0,duration:28800,decisions:25,logins:2.5,rotate:100}
});
export const scale={people:1000,agents:100,services:20,projects:20,grants:10000};
export const sha=data=>createHash('sha256').update(data).digest('hex');
export const read=file=>JSON.parse(readFileSync(file,'utf8'));
export const save=(file,data)=>writeFileSync(file,JSON.stringify(data)+'\n',{mode:0o600,flag:'wx',flush:true});
export const isMain=url=>process.argv[1] && url===pathToFileURL(resolve(process.argv[1])).href;
export class Failure extends Error{}
export function check(value,code){if(!value)throw new Failure(code)}
export async function guarded(fn){
  try{await fn()}catch(e){
    console.error(JSON.stringify({reason:e instanceof Failure?e.message:e.message==='test_acl'?'test_acl':'load_failed',
      state:/^[0-9A-Z_]{4,24}$/.test(e.code??'')?e.code:undefined,
      line:e.stack?.match(/(common|serve|fixture|generate|smoke|evaluate)\.mjs:\d+/)?.[0]}));
    process.exitCode=1;
  }
}
export function stream(file){
  const fd=openSync(file,'wx',0o600);
  return {
    add(record){
      const line=JSON.stringify(record)+'\n';
      check(writeSync(fd,line)===Buffer.byteLength(line),'short_write');
    },
    close(){try{fsyncSync(fd)}finally{closeSync(fd)}}
  };
}
