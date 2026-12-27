#!/usr/bin/env node
import {readFileSync,statSync} from 'node:fs';
import {validateManifest} from './src/manifest.mjs';
try{
  const path=process.argv[2];
  if(process.argv.length!==3 || !statSync(path).isFile() || statSync(path).size>65536)throw Error();
  const {revision,capabilities}=validateManifest(readFileSync(path));
  console.log(JSON.stringify({valid:true,revision,capabilities:Object.keys(capabilities).sort()}));
}catch{
  console.error('invalid_manifest');
  process.exitCode=1;
}
