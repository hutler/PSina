// Diagnostic only. No raw server log, OS object names, PIDs or query text leave the VM.
import {spawn} from 'node:child_process';
import {existsSync,mkdirSync,readFileSync,copyFileSync,writeFileSync,constants} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {check,save} from '../../../scripts/load/common.mjs';
import {startPg} from './wal-pg.mjs';

export function phases(log){
  const events=[];
  for(const line of log.split(/\r?\n/)){
    const match=/^(\d{10}\.\d{3})\s+LOG:\s+checkpoint (starting|complete): (.*)$/.exec(line);
    if(!match)continue;
    const [,stamp,type,data]=match;
    const event={at:Math.round(Number(stamp)*1000),type};
    if(type==='starting'){
      event.time=/\btime\b/.test(data);
      event.forced=/\bforce\b/.test(data);
      event.immediate=/\bimmediate\b/.test(data);
      event.wal=/\bwal\b/.test(data);
    }else{
      const times=/write=(\d+\.\d+) s, sync=(\d+\.\d+) s, total=(\d+\.\d+) s/.exec(data);
      check(times,'checkpoint_times');
      [event.writeMs,event.syncMs,event.totalMs]=times.slice(1).map(s=>Math.round(Number(s)*1000));
    }
    events.push(event);
  }
  return events;
}

async function startDisk(db,out){
  // Use the volume containing PGDATA, which can differ from RUNNER_TEMP.
  const dir=join(db.root,'disk-observer');
  mkdirSync(dir);
  const script=fileURLToPath(new URL('./wal-disk.ps1',import.meta.url));
  const child=spawn('pwsh',['-NoProfile','-NonInteractive','-File',script,'-Directory',dir],
    {windowsHide:true,stdio:['ignore','ignore','pipe']});
  child.stderr.setEncoding('utf8').on('data',s=>{
    if(/^disk_[a-z]+$/.test(s.trim()))console.error(s.trim());
  });
  let closed=false;
  const done=new Promise(resolve=>{
    child.once('error',()=>resolve(-1));
    child.once('close',resolve);
  }).then(code=>{closed=true;return code;});
  const deadline=performance.now()+45000;
  while(!closed && !existsSync(join(dir,'disk.ready')) && performance.now()<deadline)await delay(100);
  if(closed || !existsSync(join(dir,'disk.ready'))){
    child.kill();
    await done;
    check(false,'disk_not_ready');
  }
  return async()=>{
    writeFileSync(join(dir,'disk.stop'),'',{flag:'wx'});
    const timeout=setTimeout(()=>child.kill(),20000);
    try{check(await done===0,'disk_failed');}finally{clearTimeout(timeout);}
    copyFileSync(join(dir,'disk.ndjson'),join(out,'disk.ndjson'),constants.COPYFILE_EXCL);
  };
}

export async function selfTest(db){
  const pg=await startPg(db);
  const disk=process.platform==='win32' && await startDisk(db,db.root);
  try{
    await db.admin.query('CHECKPOINT');
    await delay(4500);
    const s=await pg.stop();
    const events=phases(readFileSync(join(db.root,'postgres.log'),'utf8'));
    console.log(JSON.stringify({settings:s.settings,events,samples:s.rows.length}));
    check(events.some(e=>e.forced) && events.some(e=>e.type==='complete') && s.rows.length>3,'probe');
  }finally{if(disk)await disk();}
  if(disk)check(readFileSync(join(db.root,'disk.ndjson'),'utf8').trim().split('\n').length>=2,'disk_probe');
}

export async function startProbe(db,out,mode){
  check(['natural','forced'].includes(mode),'wal_mode');
  const pg=await startPg(db);
  let stopDisk,control,origin;
  const timers=[],tasks=[],commands=[];
  try{
    control=await db.connectAdmin(90000);
    if(process.platform==='win32')stopDisk=await startDisk(db,out);
  }catch(e){await pg.stop();await control?.end();throw e;}
  async function execute(offset){
    const row={offset,at:Date.now(),ok:false};
    commands.push(row);
    try{
      await control.query(mode==='forced'?'CHECKPOINT':'SELECT 1');
      row.ok=true;
    }finally{row.end=Date.now();}
  }
  return {
    begin(start){
      check(!origin && Number.isSafeInteger(start),'wal_origin');
      origin=start;
      for(const offset of [107500,347500]){
        timers.push(setTimeout(()=>tasks.push(execute(offset).catch(()=>{})),Math.max(0,start+offset-Date.now())));
      }
    },
    async stop(){
      for(const timer of timers)clearTimeout(timer);
      await Promise.all(tasks);
      try{
        await control.end();
        const stats=await pg.stop();
        const events=phases(readFileSync(join(db.root,'postgres.log'),'utf8'));
        save(join(out,'wal.json'),{mode,origin,commands,events,...stats});
        check(origin && commands.length===2 && commands.every(c=>c.ok),'checkpoint_control');
        check(events.some(e=>e.type==='starting'),'missing_checkpoints');
      }finally{await stopDisk?.();}
    }
  };
}
