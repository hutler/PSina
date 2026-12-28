import {chromium} from '../../browser/index.mjs'
import {networkInterfaces} from 'node:os'
import assert from 'node:assert/strict'
const [ip,pin,executablePath]=process.argv.slice(2)
const addresses=Object.values(networkInterfaces()).flat().filter(i=>!i.internal&&i.family==='IPv4')
assert.deepEqual(addresses.map(a=>a.address),['192.168.56.11'])
assert.equal(ip,'192.168.56.10')
const server=await chromium.launchServer({host:'192.168.56.11',executablePath,headless:true,args:[
  '--no-proxy-server','--host-resolver-rules=MAP *.studio.test '+ip,'--ignore-certificate-errors-spki-list='+pin]})
const ws=new URL(server.wsEndpoint())
ws.hostname='192.168.56.11'
console.log(ws.href)
process.stdin.on('end',()=>server.close())
process.stdin.resume()
