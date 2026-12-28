import {setTimeout as delay} from 'node:timers/promises';
import {check} from '../../../scripts/load/common.mjs';

async function until(predicate,reason){
  const before=performance.now();
  while(!await predicate()){
    check(performance.now()-before<5000,reason);
    await delay(5);
  }
}

export async function pressure(lab,fixture,code,channel,alice,cursor){
  const {db}=lab;
  const count=event=>lab.logs().split(/\r?\n/).filter(line=>new RegExp('^T227 [0-9]+ '+event+' [0-9]+$').test(line)).length;
  const gate=db.migrator;
  const post=()=>channel.post('load',{...alice.body,...cursor,access_token:alice.accessToken});
  const base=count('enter');
  await gate.query('BEGIN');
  let pending;
  try{
    await gate.query("SELECT FROM psina.adapter_streams WHERE installation_id='load' FOR UPDATE");
    pending=Promise.allSettled(Array.from({length:32},post));
    await until(async()=>count('enter')===base+32 && (await db.admin.query(
      "SELECT count(*)::int AS n FROM pg_stat_activity WHERE application_name='psina-adapter' AND cardinality(pg_blocking_pids(pid))>0"
    )).rows[0].n===4,'pressure_pool');
    const [excess]=await Promise.allSettled([post()]);
    check(excess.status==='rejected','pressure_extra');
    await until(()=>count('full')===1,'pressure_limit');
    await delay(160);
  }finally{await gate.query('ROLLBACK')}
  const ok=r=>r.status===200 && r.body.allowed===true && r.body.ttl_ms>0;
  check((await pending).every(r=>r.status==='fulfilled' && ok(r.value)),'queued_response');
  await until(()=>count('enter')===base+32,'pressure_replay');
  const times=()=>lab.logs().split(/\r?\n/).filter(s=>/^T227-stage \d+ \d+ \d+$/.test(s))
    .map(line=>line.split(' ').slice(1).map(Number));
  await until(()=>times().length===base+32,'pressure_timing');
  const rows=times().slice(base);
  const queued=rows.filter(([q])=>q>=150000).length,sqlHeld=rows.filter(([, ,d])=>d>=150000).length;
  check(queued>=28 && sqlHeld>=4 && ok(await post()),'pool_recovery');

  // Stall the account lookup after reservation, before password validation.
  // Hold no locks on the attempts table. Each client owns a different account.
  const login=async i=>{
    const browser=lab.client();
    const response=await browser.post('login',{login:'person'+i,password:fixture.password,code:code(fixture.seeds[i])});
    return {...response,cookie:Boolean(browser.cookie)};
  };
  await gate.query('BEGIN');
  try{
    await gate.query('LOCK TABLE psina.local_accounts IN ACCESS EXCLUSIVE MODE');
    pending=Promise.allSettled([10,11,12,13,14].map(login));
    await until(async()=>(await db.admin.query(
      "SELECT count(*)::int AS n FROM psina.login_attempts WHERE source='127.0.0.1'"
    )).rows[0].n===5,'login_pending');
    const denied=await login(15);
    check(denied.status===403 && !denied.cookie && JSON.stringify(denied.body)==='{"error":"denied"}','login_denial');
    await until(()=>count('reservation')===1 && count('login_reserve')===1,'login_reason');
  }finally{await gate.query('ROLLBACK')}
  check((await pending).every(r=>r.status==='fulfilled' && r.value.status===200 && r.value.cookie),'login_recovery');
  check((await db.admin.query('SELECT count(*)::int AS n FROM psina.login_attempts')).rows[0].n===0,'reservation_leak');
  const recovered=await login(16);
  check(recovered.status===200 && recovered.cookie,'next_login');
  check(count('full')===1 && count('enter')===base+33 && times().length===base+33 &&
    ['login_full','login_password','login_factor','deadlock','timeout','sql','dispatch'].every(k=>!count(k)),'unexpected_event');
  check(![fixture.password,fixture.clientSecret,alice.accessToken,...fixture.seeds].some(x=>lab.logs().includes(x)),'trace_secret');
  console.log(JSON.stringify({test:'T227-queue',queued,sqlHeld,completed:32,full:1,loginPending:5,
    loginDeniedByReservation:1,recovered:true,stageMaxUs:[0,1,2].map(i=>Math.max(...rows.map(r=>r[i])))}));
}
