// JSON Lines v1. Logs and payloads from the tested process are not evidence
// and are never forwarded to the command's stdout or stderr.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';

const maxLine=65536;
export async function serve(dispatch){
  const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
  for await(const line of lines){
    if(Buffer.byteLength(line)>maxLine)throw Error('invalid_frame');
    const {id,request}=JSON.parse(line);
    const response=await dispatch(request);
    const output=JSON.stringify({id,response})+'\n';
    if(Buffer.byteLength(output)>maxLine)throw Error('invalid_frame');
    if(!process.stdout.write(output))await once(process.stdout,'drain');
  }
}

export function connect([command,...args],timeoutMs=5000){
  const child=spawn(command,args,{shell:false,stdio:['pipe','pipe','ignore'],windowsHide:true});
  let id=0,buffer='',pending,failed=false,closing=false;
  const closed=new Promise(resolve=>child.once('close',code=>{
    if(!closing || code!==0 || pending || buffer)stop();
    resolve();
  }));
  function stop(){
    if(failed)return;
    failed=true;
    if(pending){
      clearTimeout(pending.timer);
      pending.reject(Error('no_response'));
      pending=null;
    }
    if(child.exitCode===null)child.kill('SIGKILL');
  }
  child.on('error',stop);
  child.stdin.on('error',stop);
  child.stdout.on('error',stop);
  child.stdout.setEncoding('utf8');
  child.stdout.on('data',chunk=>{
    buffer+=chunk;
    if(!pending || Buffer.byteLength(buffer)>maxLine)return stop();
    if(!buffer.includes('\n'))return;
    try{
      const reply=JSON.parse(buffer);
      if(!buffer.endsWith('\n') || reply.id!==id || !Object.hasOwn(reply,'response') ||
        Object.keys(reply).length!==2)return stop();
      buffer='';
      clearTimeout(pending.timer);
      pending.resolve(reply.response);
      pending=null;
    }catch{stop();}
  });
  async function invoke(request){
    if(pending || failed || closing)throw Error('no_response');
    const line=JSON.stringify({id:++id,request})+'\n';
    if(Buffer.byteLength(line)>maxLine)throw Error('invalid_frame');
    return new Promise((resolve,reject)=>{
      pending={resolve,reject,timer:setTimeout(stop,timeoutMs)};
      child.stdin.write(line);
    });
  }
  async function close(){
    closing=true;
    child.stdin.end();
    const timer=setTimeout(stop,timeoutMs);
    await closed;
    clearTimeout(timer);
    return !failed;
  }
  return {invoke,close};
}
