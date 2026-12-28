import {requireThat} from './shares.mjs';

export const blockSize=1024**2;
function selection(value,size){
  if(!value)return [0,size-1];
  const m=/^bytes=(\d{0,10})-(\d{0,10})$/.exec(value);
  if(!m || (!m[1]&&!m[2]))return null;
  const start=m[1]?Number(m[1]):Math.max(0,size-Number(m[2]));
  const end=m[1]&&m[2]?Math.min(size-1,Number(m[2])):size-1;
  return start<=end?[start,end]:null;
}
function write(res,data){
  return new Promise((ok,fail)=>{
    const closed=()=>fail(Error('closed'));
    res.once('close',closed);
    res.write(data,error=>{
      res.off('close',closed);
      if(error)fail(error);else ok();
    });
  });
}

export async function download({req,res,user,id,shares,store,onBlock}){
  const first=await shares.authorize(user,id);
  const size=Number(first.size);
  const etag='"'+first.sha256+'"';
  const h=req.headers;
  const matches=value=>value?.split(',').some(t=>['*',etag].includes(t.trim()));
  if(h['if-match']&&!matches(h['if-match']))return res.writeHead(412).end();
  if(matches(h['if-none-match']))return res.writeHead(304,{ETag:etag}).end();
  const range=(!h['if-range']||h['if-range']===etag)?h.range:undefined;
  const selected=selection(range,size);
  if(!selected)return res.writeHead(416,{'Content-Range':'bytes */'+size}).end();
  const [start,end]=selected;
  const head=()=>res.writeHead(range?206:200,{
    'Content-Type':first.media_type,'Content-Length':end-start+1,'Accept-Ranges':'bytes',ETag:etag,
    'Content-Disposition':"attachment; filename=\"download\"; filename*=UTF-8''"+
      encodeURIComponent(first.name).replace(/['()*]/g,x=>'%'+x.charCodeAt(0).toString(16)),
    ...(range?{'Content-Range':'bytes '+start+'-'+end+'/'+size}:{})
  });
  if(req.method==='HEAD')return head().end();
  for(let offset=start;offset<=end;){
    const len=Math.min(blockSize,end-offset+1);
    const bytes=await store.read(first.version_id,offset,len);
    const since=performance.now();
    const current=await shares.authorize(user,id);
    const elapsed=performance.now()-since;
    requireThat(!res.destroyed && user.live() && elapsed<5000 &&
      current.version_id===first.version_id && current.sha256===first.sha256 && bytes.length===len);
    if(!res.headersSent)head();
    await write(res,bytes);
    offset+=len;
    if(onBlock)await onBlock({length:len,checkedMs:elapsed});
  }
  res.end();
}
