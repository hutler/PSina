// Run only on a disposable Actions worker inside the isolated client namespace.
import {chromium} from '../../browser/index.mjs'
import {totp} from '../scripts/account-lab.mjs'
import assert from 'node:assert/strict'
import {networkInterfaces} from 'node:os'
import {readFileSync} from 'node:fs'
import {origins} from './profile.mjs'
assert.equal(process.platform,'linux')
assert.deepEqual(Object.values(networkInterfaces()).flat().filter(i=>!i.internal&&i.family==='IPv4').map(i=>i.address),['192.168.56.11'])
const {ip,spki}=JSON.parse(readFileSync('session/client/server.json'))
assert.equal(ip,'192.168.56.10')
const browser=await chromium.launch({executablePath:'/usr/bin/google-chrome',headless:true,args:[
  '--no-proxy-server','--host-resolver-rules=MAP *.studio.test '+ip,'--ignore-certificate-errors-spki-list='+spki]})
try {
  const page=await browser.newPage({serviceWorkers:'block'})
  await page.goto('https://'+ip+':8450/')
  assert.equal(await page.locator('a').count(),6)
  await page.goto(origins.tasks)
  const pending=page.context().waitForEvent('page',{timeout:20000})
  await page.getByRole('button',{name:'Войти через PSina'}).click()
  const auth=await pending
  await auth.waitForURL(u=>u.origin===origins.psina,{waitUntil:'domcontentloaded',timeout:20000})
  await auth.locator('#guest').waitFor()
  assert.equal(new URL(auth.url()).origin,origins.psina)
  const {login,password,seed}=JSON.parse(readFileSync('session/operator.json'))
  for(const [key,value] of Object.entries({login,password,code:totp(seed)})){
    await auth.locator('#access [name='+key+']').fill(value).catch(()=>{throw Error('Missing issuer field '+key)})
  }
  await auth.locator('#submit').click()
  await page.locator('#psinaList').getByText('Освещение маяка').waitFor()
  console.log('PASS IP portal and PSina MFA from separate Chrome client')
} finally { await browser.close() }
