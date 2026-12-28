// T227. Coincidence within a request window is not attribution. Only the
// fixed diagnostic vocabulary crosses the boundary from the server log.
const classes={0:['full','tls'],403:['request','dispatch','timeout']};
const details=['connect','deadlock','sql','empty'];
// A failed reservation can produce two events. Only the login-specific
// outcome participates in matching. The SQL false result is supporting data.
const login=['login_full','login_reserve','login_factor','login_password'];
const names=['ready',...classes[0],...classes[403],...details,...login,'reservation'];
const linePattern=new RegExp('^T227 (0|[1-9][0-9]{0,15}) ('+names.join('|')+') (0|[1-9]|[12][0-9]|3[0-2])$');
const zero=keys=>Object.fromEntries(keys.map(key=>[key,0]));
const toleranceMs=5;

function pair(events,windows,keys){
  const candidates=[];
  for(const [index,row] of events.entries())if(keys.includes(row.event))candidates.push(index);
  const matchedByEvent=zero(keys),unmatchedByEvent=zero(keys);
  const pairs=[],missingSamples=[],missingEvents=[];
  // Earliest deadline first, taking the earliest eligible unused point.
  // The successor table handles overlapping windows and same-ms events
  // without scanning a long burst of already consumed points repeatedly.
  const next=Array.from({length:candidates.length+1},(_,i)=>i);
  function free(i){
    while(next[i]!==i){
      next[i]=next[next[i]];
      i=next[i];
    }
    return i;
  }
  for(const {from,to,index} of windows.sort((a,b)=>a.to-b.to || a.index-b.index)){
    let lo=0,hi=candidates.length;
    while(lo<hi){
      const mid=Math.floor((lo+hi)/2);
      if(events[candidates[mid]].at<from)lo=mid+1;
      else hi=mid;
    }
    const at=free(lo);
    if(at===candidates.length || events[candidates[at]].at>to){
      missingSamples.push(index);
      continue;
    }
    const eventIndex=candidates[at];
    next[at]=free(at+1);
    matchedByEvent[events[eventIndex].event]++;
    // Positions refer to the supplied samples array and the sorted events
    // array. Never copy sample properties, IDs or request bodies.
    pairs.push([index,eventIndex]);
  }
  for(let i=free(0);i<candidates.length;i=free(i+1)){
    missingEvents.push(candidates[i]);
    unmatchedByEvent[events[candidates[i]].event]++;
  }
  return {samples:windows.length,matched:pairs.length,unmatchedSamples:missingSamples.length,
    unmatchedEvents:missingEvents.length,matchedByEvent,unmatchedByEvent,pairs,missingSamples,missingEvents};
}

export function correlate(logs,samples,start){
  if(typeof logs!=='string' || !Array.isArray(samples) || !Number.isSafeInteger(start) || start<0)
    throw Error('pressure_input');
  const counts=zero(names),events=[];
  for(const line of logs.split(/\r?\n/)){
    const match=linePattern.exec(line);
    if(!match)continue;
    const at=Number(match[1]),event=match[2],occupied=Number(match[3]);
    if(!Number.isSafeInteger(at) || (event==='full' && occupied!==32))continue;
    counts[event]++;
    events.push({at,event,occupied});
  }
  if(counts.ready!==1 || events.find(e=>e.event==='ready').at>start)throw Error('pressure_ready');
  events.sort((a,b)=>a.at-b.at);
  const windows={0:[],403:[],login:[]};
  for(const [index,sample] of samples.entries()){
    const browser=sample?.kind==='login' && sample.status===403;
    if(!browser && (sample?.kind!=='decision' || (sample.status!==0 && sample.status!==403)))continue;
    const {atMs,latencyMs,status}=sample;
    if(!Number.isFinite(atMs) || atMs<0 || !Number.isFinite(latencyMs) || latencyMs<0 ||
      start+atMs+latencyMs>Number.MAX_SAFE_INTEGER-toleranceMs)throw Error('pressure_sample');
    windows[browser?'login':status].push({from:start+atMs-toleranceMs,to:start+atMs+latencyMs+toleranceMs,index});
  }
  const byStatus={0:pair(events,windows[0],classes[0]),403:pair(events,windows[403],classes[403])};
  // A nested SQL event and its outer dispatch rejection cannot account for
  // two client responses. Keep these out of both matching pools.
  const nested=Object.fromEntries(details.map(name=>[name,counts[name]]));
  return {events,counts,byStatus,login403:pair(events,windows.login,login),nested,toleranceMs};
}

export function selfTest(){
  const start=1700000000000;
  const row=(ms,event,used=0)=>'T227 '+(start+ms)+' '+event+' '+used;
  const ready=row(-1,'ready');
  const check=ok=>{if(!ok)throw Error('pressure_self_test');};
  const sample=(status,atMs,latencyMs=1)=>({kind:'decision',status,atMs,latencyMs,secret:'private'});
  const rejection=(logs,samples,reason)=>{
    try{correlate(logs,samples,start);}catch(e){check(e.message===reason);return;}
    check(false);
  };
  rejection('private',[],'pressure_ready');
  rejection(ready+'\n'+ready,[],'pressure_ready');
  rejection(row(1,'ready'),[],'pressure_ready');
  rejection(ready,[sample(403,'private')],'pressure_sample');
  const reports=correlate([ready,'private',row(1,'private'),row(1,'full',31),row(1,'request',33),
    row(1,'tls')+' private','private '+row(1,'tls'),row(5,'full',32),row(20,'deadlock'),
    row(20,'dispatch'),row(20,'sql'),row(30,'request'),row(80,'timeout'),row(50,'tls')].join('\r\n'),
    [sample(0,10),sample(0,10),sample(403,14),sample(403,20,0),
      {...sample(403,30),expected:false},{...sample(200,80),expected:false},
      {...sample(0,50),kind:'login'}],start);
  check(!JSON.stringify(reports).includes('private') && reports.events.length===8 &&
    reports.counts.full===1 && reports.counts.empty===0 && reports.nested.deadlock===1 &&
    reports.nested.sql===1 && reports.nested.connect===0);
  const a=reports.byStatus[0],b=reports.byStatus[403];
  check(a.samples===2 && a.matched===1 && a.unmatchedSamples===1 && a.unmatchedByEvent.tls===1);
  check(b.samples===3 && b.matched===2 && b.unmatchedSamples===1 && b.unmatchedEvents===1 &&
    b.matchedByEvent.dispatch===1 && b.matchedByEvent.request===1 && b.unmatchedByEvent.timeout===1);
  const ties=correlate([ready,row(33,'tls'),row(11,'tls'),row(11,'tls')].join('\n'),
    [sample(0,10,30),sample(0,11),sample(0,11)],start).byStatus[0];
  check(ties.matched===3 && new Set(ties.pairs.map(p=>p[1])).size===3);
  const simultaneous=correlate([ready,row(10,'reservation'),row(10,'login_reserve'),
    row(40,'login_full'),row(50,'login_factor')+' private'].join('\n'),
    [sample(403,10),...[10,11,40,50].map(t=>({...sample(403,t),kind:'login'}))],start);
  check(simultaneous.login403.matched===2 && simultaneous.login403.unmatchedSamples===2 &&
    simultaneous.byStatus[403].matched===0 && simultaneous.counts.reservation===1 &&
    simultaneous.counts.login_factor===0 && !JSON.stringify(simultaneous).includes('private'));
  const crossed=correlate([ready,row(10,'tls'),row(40,'dispatch')].join('\n'),
    [sample(403,10),sample(0,40)],start).byStatus;
  check(crossed[0].matched===0 && crossed[403].matched===0);
  return true;
}
