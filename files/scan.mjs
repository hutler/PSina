import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';

const directory=fileURLToPath(new URL('./checker/',import.meta.url));
export function createScanner({timeout=12000,workers=2}={}) {
  if(!Number.isInteger(timeout)||timeout<1||timeout>30000||
     !Number.isInteger(workers)||workers<1||workers>8)throw Error('configuration');
  let active=0;
  return async (buffer,type)=>{
    if(!Buffer.isBuffer(buffer)||buffer.length===0||buffer.length>25*1024**2||
       !['image/png','image/jpeg','application/pdf'].includes(type))return 'rejected';
    if(active>=workers)throw Error('unavailable');
    const digest=createHash('sha256').update(buffer).digest('hex');
    active++;
    try {
      return await new Promise((resolve,reject)=>{
        // No service credentials, writable files, child processes or native add-ons.
        const proc=spawn(process.execPath,['--permission','--allow-fs-read='+directory,
          '--max-old-space-size=160','--max-semi-space-size=4','--no-addons',
          join(directory,'inspect.mjs'),type],{
          cwd:directory,env:{},windowsHide:true,stdio:['pipe','pipe','ignore']});
        let reply='',failed=false;
        const stop=()=>{failed=true;proc.kill('SIGKILL');};
        const timer=setTimeout(stop,timeout);
        proc.stdout.setEncoding('ascii');
        proc.stdout.on('data',data=>{reply+=data;if(reply.length>80)stop();});
        proc.stdin.on('error',stop);
        proc.on('error',()=>{failed=true;});
        proc.on('close',code=>{
          clearTimeout(timer);
          if(!failed && code===0 && reply==='ready '+digest)return resolve('ready');
          if(!failed && code===0 && reply==='rejected '+digest)return resolve('rejected');
          reject(Error('unavailable'));
        });
        proc.stdin.end(buffer);
      });
    } finally {active--;}
  };
}
export const scan=createScanner();
