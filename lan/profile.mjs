import {isIPv4} from 'node:net'
import {networkInterfaces} from 'node:os'
import {lookup} from 'node:dns/promises'
import {createServer} from 'node:net'
import {once} from 'node:events'
import {pathToFileURL} from 'node:url'
import assert from 'node:assert/strict'

export const hosts=Object.freeze({psina:8443,tasks:8445,smelter:8446,shnir:8447,lode:8448,kb:8449})
export const origins=Object.fromEntries(Object.entries(hosts).map(([k,p])=>[k,'https://'+k+'.studio.test:'+p]))
export function profile(ip) {
  assert(isIPv4(ip)&&/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(ip),'Use the private IPv4 of the Ubuntu host')
  return {ip,issuer:origins.psina,adapter:'https://psina.studio.test:8444',hostsLine:ip+' '+Object.keys(hosts).map(k=>k+'.studio.test').join(' '),
    clients:Object.entries(origins).slice(1).map(([name,origin])=>({name,origin,callback:origin+'/callback',logout:origin+'/backchannel'}))}
}
export async function preflight(ip,mode='server'){
  const config=profile(ip)
  assert(['server','client'].includes(mode))
  if(mode==='server')assert(Object.values(networkInterfaces()).flat().some(x=>!x.internal&&x.address===ip),'Server does not own '+ip)
  for(const name of Object.keys(hosts)){
    const address=name+'.studio.test'
    const records=await lookup(address,{all:true})
    assert(records.length&&records.every(x=>x.address===ip),'DNS mismatch for '+address)
  }
  if(mode==='server') for(const port of [...Object.values(hosts),8444,8450]) {
    const s=createServer().listen({host:ip,port,exclusive:true})
    await once(s,'listening')
    await new Promise(resolve=>s.close(resolve))
  }
  return config
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
  const [mode,ip]=process.argv.slice(2)
  console.log(JSON.stringify(mode==='plan'?profile(ip):await preflight(ip,mode),null,2))
}
