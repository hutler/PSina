// Instrument ONLY a clean Actions checkout used for the disposable WAL jobs.
// No build flag, logging option or diagnostic route in the shipped issuer.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync} from 'node:fs';

assert.equal(process.env.GITHUB_ACTIONS,'true');
assert.equal(process.env.GITHUB_WORKFLOW,'PSina T227 WAL and checkpoints');
execFileSync('git',['diff','--quiet','HEAD','--','src']);
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
const files=['src/adapter_tls.rs','src/adapter.rs','src/auth.rs'];
const {instrument}=await import('./pressure-overlay.mjs');
const output=instrument(...files.map(read));
files.forEach((file,i)=>writeFileSync(file,output[i]));
