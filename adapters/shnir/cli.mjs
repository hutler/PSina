#!/usr/bin/env node
// The launcher authenticates once and passes a private, session-bound IPC
// channel. No option accepts a credential, a role, a project or a raw flag.
const [action,...argv]=process.argv.slice(2);
const denied=()=>{ process.exitCode=1; process.stdout.write('{"error":"denied"}\n'); };
function command() {
  if(argv.some(s=>s.startsWith('-'))) return;
  switch(action) {
    case 'summary': case 'export':
      if(!argv.length) return {action};
      break;
    case 'search':
      if(argv.length===1) return {action,args:{q:argv[0]}};
      break;
    case 'open':
      if(argv.length===1) return {action,path:argv[0]};
      break;
    case 'dump': case 'attachment':
      if(argv.length===2) return {action,args:{event:argv[0],file:argv[1]}};
  }
}
const request=command();
if(!request || !process.connected) {
  denied();
  if(process.connected) process.disconnect();
} else {
  process.once('message',reply=>{
    if(reply?.ok===true) process.stdout.write(JSON.stringify(reply.data)+'\n');
    else denied();
    process.disconnect();
  });
  process.send(request);
}
