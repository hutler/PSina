import {createHash,createHmac,timingSafeEqual,X509Certificate} from 'node:crypto';
import {isIPv4} from 'node:net';
import {identifier} from '../vendor/activity/contract.mjs';
import {strictJSON,validated} from './manifest.mjs';

const pin=cert=>createHash('sha256').update(cert.raw).digest('hex');
const hex=s=>typeof s==='string' && /^[a-f0-9]{64}$/.test(s);
function address(origin,ip,leaf){
  const url=new URL(origin);
  if(!isIPv4(ip) || origin!==url.origin || origin.length>512 || url.protocol!=='https:' || url.port==='0')return false;
  const [a,b,c]=ip.split('.').map(Number);
  if(!a || a>=224 || (a===169 && b===254) || (a===100 && b>=64 && b<=127) ||
     (a===192 && b===0 && c===0) || ip==='168.63.129.16')return false;
  const h=url.hostname;
  return isIPv4(h)?h===ip && leaf.checkIP(ip):
    (h!=='localhost'||a===127) && h.length<=253 &&
    h.split('.').every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)) && leaf.checkHost(h);
}

export function createProbe(options){
  try{
    const {manifest,studio,installation,origin,ip,cert,adapterCert,secret}=options;
    const leaf=new X509Certificate(cert);
    if(!validated(manifest) || !identifier(studio) || !identifier(installation) ||
       !address(origin,ip,leaf) || !(secret instanceof Uint8Array) || secret.length!==32 ||
       Boolean(manifest.capabilities.permissions)!==(adapterCert!=null))throw Error();
    const {service_type:product,revision}=manifest;
    const tls_fingerprint=pin(leaf);
    const adapter_fingerprint=adapterCert==null?null:pin(new X509Certificate(adapterCert));
    if(adapter_fingerprint===tls_fingerprint)throw Error();
    const target=Object.freeze({installation,studio,product,revision,origin,ip,tls_fingerprint,adapter_fingerprint,
      redirect_uri:origin+'/callback',logout_uri:origin+'/backchannel'});
    const key=Buffer.from(secret);
    let active=true;
    function close(){active=false;key.fill(0);clearTimeout(timer);}
    const timer=setTimeout(close,300000);
    timer.unref();
    function mac(side,nonce){
      return createHmac('sha256',key).update(JSON.stringify(['psina-probe-v1',side,installation,studio,
        product,revision,origin,target.redirect_uri,target.logout_uri,adapter_fingerprint,nonce])).digest();
    }
    async function handle(req,res){
      const reply=(status,data={})=>{res.writeHead(status,{'Content-Type':'application/json',
        'Cache-Control':'no-store','Connection':'close'}).end(JSON.stringify(data));};
      try{
        if(!active || !req.socket.encrypted || req.method!=='POST' || req.url!=='/.well-known/psina/probe' ||
          req.headersDistinct.host?.length!==1 || 'https://'+req.headers.host!==origin)return reply(404);
        if(req.headersDistinct['content-type']?.length!==1 ||
          req.headers['content-type']!=='application/json')return reply(415);
        const parts=[];
        let size=0;
        for await(const part of req){
          if((size+=part.length)>1024)return reply(413);
          parts.push(part);
        }
        const body=strictJSON(Buffer.concat(parts));
        if(Object.keys(body).length!==3 || body.installation!==installation ||
          !hex(body.nonce) || !hex(body.mac))return reply(400);
        if(!active || !timingSafeEqual(mac('request',body.nonce),Buffer.from(body.mac,'hex')))return reply(403);
        const result={nonce:body.nonce,mac:mac('response',body.nonce).toString('hex')};
        close();
        reply(200,result);
      }catch{if(res.headersSent)res.destroy();else reply(400);}
    }
    return Object.freeze({target,handle,close});
  }catch{throw Error('invalid_probe_configuration');}
}
