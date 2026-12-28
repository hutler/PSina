// Use a private source copy and a private Cargo target. Never run this issuer
// against an external database or leave the instrumented binary in target/debug.
import {execFileSync} from 'node:child_process';
import {copyFileSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {tmpdir} from 'node:os';
import {instrument} from './pressure-overlay.mjs';
import assert from 'node:assert/strict';

assert.deepEqual(process.argv.slice(2),['--disposable-test']);
const files=execFileSync('git',['ls-files','-z','--','src','web','examples','schemas','migrations',
  'Cargo.toml','Cargo.lock','build.rs'],{encoding:'utf8'}).split('\0').filter(Boolean);
const root=mkdtempSync(join(tmpdir(),'psina-9cb-'));
try{
  for(const name of files){
    const path=join(root,name);
    mkdirSync(dirname(path),{recursive:true});
    copyFileSync(name,path);
  }
  const sources=['adapter_tls','adapter','auth'].map(name=>join(root,'src',name+'.rs'));
  const overlay=instrument(...sources.map(path=>readFileSync(path,'utf8').replaceAll('\r\n','\n')),true);
  sources.forEach((path,i)=>writeFileSync(path,overlay[i]));
  const env={...process.env,CARGO_TARGET_DIR:join(root,'target')};
  const options={env,stdio:'inherit',windowsHide:true};
  execFileSync('cargo',['build','-q','--offline','--locked','--bin','psina','--example','lab-cert'],{...options,cwd:root});
  for(const args of [['pressure-control.mjs'],['locks.mjs','--pressure']]){
    execFileSync(process.execPath,['tests/sdk/load/'+args[0],...args.slice(1)],options);
  }
}finally{rmSync(root,{recursive:true,force:true,maxRetries:4})}
