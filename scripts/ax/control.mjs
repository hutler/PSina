// One reviewed request, one interactive account session, no token files.
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline/promises';
import {Writable} from 'node:stream';
import {bytes,privatePath} from '../operations/operator.mjs';
import {call} from '../operations/launch.mjs';

let stage='arguments';
function need(ok) { if(!ok) throw Error(); }
const fields=new Map([
  ['map',['project','local_project','targets']],
  ['bind-client',['client_id']],
  ['inventory-report',['inventory_id']],
  ['mode',['inventory_id','mode','pilot','confirm']],
  ['status',[]],
]);
function validate(body) {
  if(body.action==='register-agent') {
    need(Object.keys(body).sort().join()==='action,public_key' && /^[a-f0-9]{64}$/.test(body.public_key));
    return;
  }
  need(fields.has(body.action));
  const expected=['action','installation',...fields.get(body.action)].sort();
  need(Object.keys(body).sort().join()===expected.join());
  need(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/.test(body.installation));
  if(body.action==='mode') need(body.confirm===true && ['pilot','managed','standalone'].includes(body.mode));
  if(body.action==='map') need(Array.isArray(body.targets) && body.targets.length &&
    body.targets.every(t=>Object.keys(t).sort().join()==='local_role,object_id,object_type,operation'));
}

async function run([origin,caFile,file,...extra]) {
  need(!extra.length && process.stdin.isTTY && process.stdout.isTTY && process.stderr.isTTY);
  const url=new URL(origin);
  need(url.protocol==='https:' && origin===url.origin);
  const ca=bytes(caFile);
  let command;
  if(file!=='identity') {
    privatePath(file);
    command=JSON.parse(bytes(file,16384));
    validate(command);
  }
  const summary=JSON.stringify(command??{action:'identity'});
  need(!/[\u007f-\uffff]/.test(summary)); // No direction overrides or terminal escapes.
  console.log(origin,summary);
  const hidden=new Writable({write(_chunk,_encoding,done){done();}});
  const rl=createInterface({input:process.stdin,output:hidden,terminal:true,historySize:0});
  const abort=new AbortController();
  rl.on('SIGINT',()=>abort.abort());
  async function ask(label) {
    process.stdout.write(label+' (ввод скрыт) > ');
    const value=await rl.question('',{signal:abort.signal});
    process.stdout.write('\n');
    return value;
  }
  let session;
  try {
    stage='approval';
    need(await ask('Сверьте узел и команду. Для подтверждения введите YES')==='YES');
    const login=await ask('Логин'),password=await ask('Пароль'),code=await ask('Следующий код TOTP');
    stage='login';
    need(/^\d{6}$/.test(code));
    const signed=await call(origin,ca,'/auth/login',{login,password,code});
    need(signed.status===200 && signed.cookie?.startsWith('__Host-psina=') && signed.body.csrf);
    session=(path,body)=>call(origin,ca,path,body,signed.cookie,signed.body.csrf);
    stage='identity';
    const me=await session('/api/v1/whoami');
    const actor=me.body.data;
    need(me.status===200 && actor?.login===login && actor.id && actor.studio_id);
    if(!command) return {account:createHash('sha256').update(JSON.stringify([actor.studio_id,actor.id])).digest('hex')};
    if(command.action==='register-agent') {
      stage=command.action;
      const {status,body}=await session('/auth/machine',{action:'register',kind:'agent',owner:actor.id,
        public_key:command.public_key});
      need(status===200 && body?.ok && body.executor_id && body.version && body.challenge);
      return {executor_id:body.executor_id,version:body.version,challenge:body.challenge};
    }
    need(actor.owner===true);
    stage=command.action;
    const r=await session('/auth/adapter',command);
    need(r.status===200 && typeof r.body==='object' && r.body!==null);
    if(command.action==='inventory-report' || command.action==='status') return r.body;
    need(r.body.ok===true);
    return {ok:true,waiting:r.body.waiting};
  } finally {
    rl.close();
    if(session) {
      const previous=stage;
      stage='logout';
      need((await session('/auth/logout',{})).status===200);
      stage=previous;
    }
  }
}
try {
  console.log(JSON.stringify(await run(process.argv.slice(2))));
} catch {
  console.error(JSON.stringify({ok:false,stage}));
  process.exitCode=1;
}
