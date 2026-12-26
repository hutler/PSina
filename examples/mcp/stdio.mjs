// MCP over stdio. The profile belongs to one executor and one product.
// Key material and signed requests never appear in tool arguments or output.
import {createPrivateKey,randomUUID} from 'node:crypto';
import {readFileSync,lstatSync} from 'node:fs';
import {request} from 'node:https';
import {isAbsolute} from 'node:path';
import {createInterface} from 'node:readline';
import {signerFromKey} from '../adapter/proof.mjs';

const protocolVersion='2025-06-18';
const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const safe=/^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/;
const record=v=>v!==null && typeof v==='object' && !Array.isArray(v);
const requireValid=v=>{if(!v)throw Error('denied')};
function file(path,privateFile=true) {
  requireValid(isAbsolute(path));
  const stat=lstatSync(path);
  requireValid(stat.isFile() && stat.size<=1048576 && (!privateFile || process.platform==='win32' || !(stat.mode&0o077)));
  return readFileSync(path);
}
function profile() {
  requireValid(process.argv.length===4 && process.argv[2]==='--profile');
  const p=JSON.parse(file(process.argv[3]));
  const origin=new URL(p.product);
  requireValid(origin.protocol==='https:' && origin.origin===p.product && safe.test(p.executor_id)
    && safe.test(p.installation) && Number.isSafeInteger(p.version) && p.version>0);
  const signer=signerFromKey(createPrivateKey(file(p.key_file)));
  const ca=file(p.ca_file,false);
  const identity={executor_id:p.executor_id,installation:p.installation,version:p.version};
  const send=async (name,args={},reservation)=> {
    const proof=signer.sign({...identity,action:'agent/'+name,nonce:randomUUID(),time:Date.now(),...args});
    const result=await new Promise((resolve,reject)=>{
      const req=request(origin.origin+'/agent',{method:'POST',agent:false,ca,minVersion:'TLSv1.3',
        rejectUnauthorized:true,headers:{'content-type':'application/json'},signal:AbortSignal.timeout(10000)},async res=>{
        try {
          requireValid(res.statusCode===200);
          let size=0;
          const chunks=[];
          for await(const part of res) {
            size+=part.length;
            requireValid(size<=4*1024*1024);
            chunks.push(part);
          }
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch(e){reject(e);}
        finally {res.destroy();}
      });
      req.on('error',reject);
      req.end(JSON.stringify({proof,reservation}));
    });
    requireValid(record(result));
    return result;
  };
  return async (name,args)=>{
    if(name!=='execute')return send(name,args);
    const grant=await send('status',{grant_id:args.grant_id});
    requireValid(grant.executor_id===identity.executor_id && grant.installation_id===identity.installation &&
      grant.key_version===identity.version && grant.grant_id===args.grant_id && grant.kind==='agent' &&
      record(grant.params) && (grant.available || grant.decisions.some(d=>d.request_id===args.request_id)));
    const {generation,project_id,object_type,object_id,operation,params}=grant;
    return send('execute',args,signer.sign({...identity,action:'reserve',...args,generation,project_id,
      object_type,object_id,operation,params}));
  };
}
const descriptions={
  whoami:'Идентификатор подключённого агента',
  list:'Список разрешённых действий',
  status:'Статус конкретного поручения',
  execute:'Выполнить выданное действие с постоянным ID запроса',
  result:'Передать сохранённую продуктом квитанцию повторно'
};
const {mcp}=JSON.parse(readFileSync(new URL('../../schemas/v1/operations.json',import.meta.url)));
const tools=mcp.filter(t=>Object.hasOwn(descriptions,t.name)&&t.channels.includes('mcp'))
  .map(({name,args:required})=>({name:'psina_'+name,description:descriptions[name],inputSchema:{type:'object',
  properties:Object.fromEntries(required.map(key=>[key,{type:'string',format:'uuid'}])),
  required,additionalProperties:false}}));
const error=(code,message)=>({error:{code,message}});
const success=result=>({result});
async function serve(call) {
  let phase=0;
  async function handle({method,params={}}) {
    if(method==='ping')return success({});
    if(method==='initialize' && !phase){
      phase=1;
      return success({protocolVersion,capabilities:{tools:{listChanged:false}},
        serverInfo:{name:'psina-agent',version:'1.0.0-rc.1'}});
    }
    if(phase!==2)return error(-32600,'Not initialized');
    if(method==='tools/list')return success({tools});
    if(method!=='tools/call')return error(-32601,'Method not found');
    if(!record(params) || Object.keys(params).some(k=>!['name','arguments','_meta'].includes(k)))
      return error(-32602,'Invalid params');
    const tool=tools.find(t=>t.name===params.name),args=params.arguments??{};
    if(!tool || !record(args) || Object.keys(args).length!==tool.inputSchema.required.length ||
        !tool.inputSchema.required.every(k=>Object.hasOwn(args,k)&&typeof args[k]==='string'&&uuid.test(args[k])))
      return error(-32602,'Invalid params');
    try {
      const result=await call(tool.name.slice(6),args);
      return success({content:[{type:'text',text:JSON.stringify(result)}],isError:false});
    } catch {
      return success({content:[{type:'text',text:'{"state":"denied","reason":"not_available"}'}],isError:true});
    }
  }
  for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})) {
    let packet,id=null;
    try {
      requireValid(Buffer.byteLength(line)<=16384);
      const req=JSON.parse(line);
      if(!record(req)||req.jsonrpc!=='2.0'||typeof req.method!=='string')packet=error(-32600,'Invalid request');
      else if(!Object.hasOwn(req,'id')) {
        if(req.method==='notifications/initialized' && phase===1)phase=2;
        continue;
      } else {
        requireValid(typeof req.id==='string' || Number.isSafeInteger(req.id));
        id=req.id;
        packet=await handle(req);
      }
    } catch {packet=error(-32700,'Parse error');}
    process.stdout.write(JSON.stringify({jsonrpc:'2.0',id,...packet})+'\n');
  }
}
try {await serve(profile());} catch {process.stderr.write('psina-mcp: unavailable\n');process.exitCode=2;}
