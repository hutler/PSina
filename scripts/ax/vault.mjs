// Copy the installer credential into the independent operator ACL, never stdout.
import {randomBytes} from 'node:crypto';
import {dirname,isAbsolute,join} from 'node:path';
import {bytes,privatePath,requireState as need,save} from '../operations/operator.mjs';

try {
  const [action,destination,...extra]=process.argv.slice(2);
  need(!extra.length && ['db-password','backup-key'].includes(action) && isAbsolute(destination));
  privatePath(dirname(destination));
  const root=process.platform==='win32'?'C:\\Program Files\\PSina':'/srv/psina';
  const data=action==='backup-key'?randomBytes(32):bytes(join(root,'db','initpw'),65);
  if(action==='db-password') need(/^[0-9a-f]{64}\n$/.test(data.toString('utf8')));
  save(destination,data);
  privatePath(destination);
  console.log(JSON.stringify({ok:true,action}));
} catch {
  console.error(JSON.stringify({ok:false,reason:'check_private_directory_and_unused_path'}));
  process.exitCode=1;
}
