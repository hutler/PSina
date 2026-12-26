// Render the one-use answer file only inside the private Actions scratch directory.
import {createHash,createPublicKey,randomBytes,randomUUID,verify} from 'node:crypto';
import {cpSync,existsSync,readFileSync,readdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';

const [vm]=process.argv.slice(2);
const {GITHUB_ACTIONS,AUTHORIZED,RUNNER_TEMP,RUNNER_OS}=process.env;
if(GITHUB_ACTIONS!=='true' || AUTHORIZED!=='true' || RUNNER_OS!=='Linux' ||
  !vm?.startsWith(RUNNER_TEMP+'/a09-windows.'))throw Error('wrong_environment');
const seed=join(vm,'seed'),stage=join(RUNNER_TEMP,'a09-transfer');
const delivery=join(stage,'delivery'),trusted=join(stage,'trusted');
const save=(file,data)=>writeFileSync(file,data,{mode:0o600,flag:'wx'});
const sha=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
const copy=(from,to)=>cpSync(from,to,{recursive:true,errorOnExist:true,force:false});
const manifest=join(delivery,'manifest.json');
const publicKey=createPublicKey({key:readFileSync(join(trusted,'release.spki.der')),format:'der',type:'spki'});
if(publicKey.asymmetricKeyType!=='ed25519' ||
    !verify(null,readFileSync(manifest),publicKey,readFileSync(join(delivery,'manifest.sig'))))
  throw Error('invalid_manifest_signature');
const inventory=JSON.parse(readFileSync(manifest));
if(inventory.platform!=='windows-x64' || inventory.version!=='1.0.0-rc.1' ||
  existsSync(join(delivery,'postgres')))throw Error('wrong_transfer');
// The original manifest covers all these files; the Windows verifier runs again in the guest.
for(const folder of ['bin','lib','share']){
  copy(join('node_modules/@embedded-postgres/windows-x64/native',folder),join(delivery,'postgres',folder));
}
const files=new Map(inventory.files.map(f=>[f.path,f]));
function check(dir,prefix=''){
  for(const item of readdirSync(dir,{withFileTypes:true})){
    const name=prefix+item.name,path=join(dir,item.name);
    if(item.isDirectory())check(path,name+'/');
    else if(!item.isFile())throw Error('irregular_file');
    else if(!['manifest.json','manifest.sig'].includes(name)){
      if(files.get(name)?.sha256!==sha(path))throw Error('file_mismatch');
      files.delete(name);
    }
  }
}
check(delivery);
if(files.size)throw Error('missing_payload');
// The trusted tools come from the checked-out revision, independently of delivery.
copy('scripts/bundle/verify.mjs',join(trusted,'verify.mjs'));
copy('scripts/install',join(trusted,'install'));
copy('scripts/test-install.mjs',join(stage,'test-install.mjs'));
save(join(stage,'runner-only'),'');
const serial='A09-'+randomBytes(12).toString('hex');
const uuid=randomUUID();
save(join(vm,'uuid'),uuid);
save(join(seed,'VMID.TXT'),uuid+' '+serial);
save(join(vm,'serial'),serial);
save(join(seed,'A09.cmd'),[
  '@echo off',
  'echo A09 setupcomplete>COM1',
  'for %%i in (D E F G H) do if exist %%i:\\guest.ps1 set "lab=%%i:"',
  'if not defined lab echo A09 failed media>COM1',
  'if not defined lab exit /b 1',
  'echo A09 launching>COM1',
  '%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "%lab%\\guest.ps1" -Mode Prepare',
  'if not exist C:\\Stage\\windows-guest.ps1 echo A09 failed prepare>COM1',
  'exit /b 0',''
].join('\r\n'));
const template=file=>readFileSync(new URL(file,import.meta.url),'utf8');
save(join(seed,'guest.ps1'),template('windows-guest.ps1').replace('@@SERIAL@@',serial).replace('@@UUID@@',uuid));
save(join(seed,'Autounattend.xml'),template('windows-unattend.xml')
  .replace('@@AUTHORIZED@@',AUTHORIZED)
  .replace('@@PASSWORD@@','A9z!'+randomBytes(32).toString('hex')));
