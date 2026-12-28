// Serve the extracted upstream release unchanged. Generate only the deployment
// configuration. Requests may carry Matrix login tokens, so never log URLs.
import {once} from 'node:events';
import {createServer} from 'node:https';
import {readFile,realpath,stat} from 'node:fs/promises';
import {extname,isAbsolute,join,relative} from 'node:path';

const mime={
  '.html':'text/html; charset=utf-8','.js':'text/javascript','.mjs':'text/javascript',
  '.css':'text/css','.json':'application/json','.wasm':'application/wasm',
  '.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp',
  '.gif':'image/gif','.ico':'image/x-icon','.svg':'image/svg+xml','.avif':'image/avif',
  '.woff':'font/woff','.woff2':'font/woff2','.ttf':'font/ttf','.ogg':'audio/ogg',
  '.mp3':'audio/mpeg','.webmanifest':'application/manifest+json','.txt':'text/plain'
};

export async function startElement({origin,cert,key}){
  if(!process.env.ELEMENT_DIR || new URL(origin).protocol!=='https:' || new URL(origin).origin!==origin)
    throw Error('element_configuration');
  const root=await realpath(process.env.ELEMENT_DIR);
  if(!(await stat(join(root,'index.html'))).isFile())throw Error('element_directory');
  const host='127.0.0.3';
  const config=JSON.stringify({
    default_server_config:{'m.homeserver':{base_url:origin,server_name:'chat.test'}},
    disable_custom_urls:true,disable_guests:true,disable_3pid_login:true,
    sso_redirect_options:{immediate:true},
    integrations_ui_url:'',integrations_rest_url:'',integrations_widgets_urls:[],
  });
  const server=createServer({cert,key,minVersion:'TLSv1.3'},async(req,res)=>{
    const send=(status,type,body)=>res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store',
      'Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY'})
      .end(req.method==='HEAD'?undefined:body);
    try{
      if(req.headers.host!==host+':'+server.address().port || !['HEAD','GET'].includes(req.method))
        return send(400,'text/plain','');
      const path=decodeURIComponent(req.url.split('?')[0]);
      if(path==='/config.json'||path==='/config.'+host+'.json')
        return send(200,mime['.json'],config);
      const parts=path==='/'?['index.html']:path.slice(1).split('/');
      if(!path.startsWith('/') || parts.some(p=>!p || p==='.' || p==='..' || /[\\:\0]/.test(p)))
        return send(404,'text/plain','');
      const file=await realpath(join(root,...parts));
      const local=relative(root,file);
      if(!local || isAbsolute(local) || local.startsWith('..') || !(await stat(file)).isFile())
        return send(404,'text/plain','');
      return send(200,mime[extname(file).toLowerCase()]||'application/octet-stream',await readFile(file));
    }catch{send(404,'text/plain','');}
  });
  server.listen(0,host);
  await once(server,'listening');
  return {origin:'https://'+host+':'+server.address().port,async close(){
    const done=new Promise(ok=>server.close(ok));
    server.closeAllConnections();
    await done;
  }};
}
