// Windows hosts the real browser and PSina. Only Synapse runs under TCG.
// Forward opaque TLS between the two 127.0.0.4 endpoints. No public bind.
import {spawn} from 'node:child_process';
import {createServer,connect} from 'node:net';
import {once} from 'node:events';
import {join} from 'node:path';

export async function guest(config,port,onControl){
  const issuer=Number(new URL(config.oidc_providers[0].issuer).port);
  const control=createServer();
  const sockets=new Set();
  function track(s){
    sockets.add(s);
    s.once('close',()=>sockets.delete(s));
    s.on('error',()=>s.destroy());
    return s;
  }
  const proxy=createServer(socket=>{
    const remote=track(connect(issuer,'127.0.0.4'));
    track(socket).pipe(remote).pipe(socket);
    socket.on('close',()=>remote.destroy());
    remote.on('close',()=>socket.destroy());
  });
  const close=()=>{
    proxy.close();
    control.close();
    for(const s of sockets)s.destroy();
  };
  try{
    proxy.listen(issuer,'127.0.0.1');
    await once(proxy,'listening');
    control.on('connection',socket=>{
      track(socket).once('data',data=>{
        if(data.toString()!=='pilot-ready\n')return socket.destroy();
        control.close();
        socket.write(JSON.stringify(config)+'\n');
        onControl?.(socket,socket);
        console.log('Private Linux guest ready');
      });
    });
    control.listen(0,'127.0.0.1');
    await once(control,'listening');
    const cwd=join(process.env.RUNNER_TEMP,'m21packages');
    const child=spawn(join(cwd,'qemu','qemu-system-x86_64.exe'),[
      '-nodefaults','-no-reboot','-display','none','-serial','stdio',
      '-accel','tcg,thread=multi','-cpu','max','-m','2048','-smp','2',
      '-kernel','linux','-initrd','initrd.gz','-append',
      'console=ttyS0 quiet panic=1 net.ifnames=0 rdinit=/pilot pilot.port='+control.address().port,
      '-netdev','user,id=private,hostfwd=tcp:127.0.0.1:'+port+'-10.0.2.15:'+port,
      '-device','e1000,netdev=private'
    ],{cwd,windowsHide:true});
    child.once('close',close);
    return child;
  }catch(error){ close();throw error; }
}
