// HTTPS boundary for a private Synapse listener. No admin, federation,
// password, registration or alternate login routes are publicly forwarded.
import {createServer} from 'node:https';
import {request} from 'node:http';
import {once} from 'node:events';

const cb='/_synapse/client/oidc/callback';
const back='/_synapse/client/oidc/backchannel_logout';
const login=/^\/_matrix\/client\/(?:v3|r0)\/login$/;
const start=/^\/_matrix\/client\/(?:v3|r0)\/login\/sso\/redirect(?:\/oidc-psina)?$/;
const allowed=/^\/_matrix\/client\/(?:v3|r0|v1)\/(?:sync|keys|capabilities|devices|rooms|joined_rooms|account_data|profile|pushrules|pushers|presence|user|voip|notifications|logout|refresh|room_keys|sendToDevice|createRoom|directory|publicRooms|join|leave|search|thirdparty|user_directory|media|events|initialSync|filter|account\/whoami)(?:\/|$)/;
async function read(stream,max){
  const parts=[];
  let size=0;
  for await(const part of stream){
    if((size+=part.length)>max)throw Error('limit');
    parts.push(part);
  }
  return Buffer.concat(parts);
}
export async function front({origin,element,base,key,cert,observeLogout}){
  const target=new URL(base),publicURL=new URL(origin);
  if(![origin,element].every(o=>new URL(o).origin===o && o.startsWith('https://')) ||
    origin===element || target.origin!==base || target.protocol!=='http:' ||
    target.hostname!=='127.0.0.1')throw Error('config');
  let active=true,logoutOnly=false;
  const server=createServer({key,cert,minVersion:'TLSv1.2'},async(req,res)=>{
    const stop=(status=403)=>{if(!res.headersSent)res.writeHead(status,{'Cache-Control':'no-store'});res.end();};
    try{
      if(!active && !(logoutOnly && req.method==='POST' && req.url===back))return stop(503);
      if(req.headers.host!==publicURL.host || !req.url.startsWith('/'))return stop();
      const url=new URL(req.url,origin),path=url.pathname,method=req.method;
      if(url.origin!==origin || path!==req.url.split('?')[0] || /%2e|%5c|%00/i.test(path))return stop();
      if(path==='/' && method==='GET'){
        res.writeHead(302,{Location:element+'/', 'Cache-Control':'no-store'});return res.end();
      }
      if(req.headers.origin && req.headers.origin!==element && req.headers.origin!==origin)return stop();
      const isLogin=login.test(path);
      let body;
      if(method==='OPTIONS' && path.startsWith('/_matrix/client/')){
        res.writeHead(204,{'Access-Control-Allow-Origin':element,
          'Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS',
          'Access-Control-Allow-Headers':'Authorization,Content-Type,X-Requested-With'});
        return res.end();
      }
      if(isLogin && method==='POST'){
        const data=JSON.parse(await read(req,16384));
        if(data.type!=='m.login.token'||typeof data.token!=='string')return stop();
        body=Buffer.from(JSON.stringify({type:data.type,token:data.token,device_id:data.device_id,
          initial_device_display_name:data.initial_device_display_name,refresh_token:data.refresh_token}));
      }else if(start.test(path) && method==='GET'){
        const links=url.searchParams.getAll('redirectUrl');
        if(links.length!==1 || !links[0].startsWith(element+'/') || new URL(links[0]).origin!==element)return stop();
      }else if(path===back && method==='POST'){
        if(!req.headers['content-type']?.startsWith('application/x-www-form-urlencoded'))return stop();
        body=await read(req,32768);
      }else if(!((isLogin || path===cb || path==='/_matrix/client/versions') && method==='GET') &&
        !(allowed.test(path) && ['GET','PUT','POST','DELETE'].includes(method)))return stop(404);
      const headers={host:publicURL.host,'x-forwarded-proto':'https','x-forwarded-for':req.socket.remoteAddress};
      for(const name of ['authorization','content-type','origin','accept'])if(req.headers[name])headers[name]=req.headers[name];
      if(path===cb && req.headers.cookie)headers.cookie=req.headers.cookie;
      if(body)headers['content-length']=body.length;
      const upstream=request({hostname:target.hostname,port:target.port,method,path:req.url,headers,
        timeout:65000},async reply=>{
        try{
          const h={...reply.headers,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'};
          for(const k of ['connection','transfer-encoding','cache-control','server','referrer-policy'])delete h[k];
          if(path===back && observeLogout)observeLogout(reply.statusCode,body);
          if(isLogin && method==='GET' && reply.statusCode===200){
            const result=JSON.parse(await read(reply,65536));
            result.flows=result.flows.filter(f=>['m.login.sso','m.login.token'].includes(f.type));
            delete h['content-length'];
            res.writeHead(200,h);return res.end(JSON.stringify(result));
          }
          res.writeHead(reply.statusCode,h);
          reply.on('error',()=>res.destroy()).pipe(res);
        }catch{stop(502);}
      });
      upstream.on('error',()=>stop(502)).on('timeout',()=>upstream.destroy());
      res.once('close',()=>upstream.destroy());
      if(body)upstream.end(body);else req.pipe(upstream);
    }catch{stop();}
  });
  server.listen(Number(publicURL.port||443),publicURL.hostname);
  await once(server,'listening');
  return {pause(){active=false;logoutOnly=false;server.closeAllConnections();},
    resumeLogout(){if(active)throw Error('not_paused');logoutOnly=true;},
    async close(){const done=once(server,'close');server.close();server.closeAllConnections();await done;}};
}
