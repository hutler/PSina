import assert from 'node:assert/strict';
import {createPublicKey,generateKeyPairSync,randomUUID,verify} from 'node:crypto';
import test from 'node:test';
import {createSigner,signerFromKey} from '../examples/adapter/proof.mjs';

const domain = Buffer.from('PSina/machine/v1\0','ascii');
const input = Object.freeze({
  installation:'lode-a',action:'reserve',executor_id:'agent1',version:7,request_id:randomUUID(),
  params:{path:'Папка',values:[null,true,0,-Number.MAX_SAFE_INTEGER,Number.MAX_SAFE_INTEGER]}
});

test('Ed25519 identity and the signed bytes stay bound to the exact operation',() => {
  const signer = createSigner();
  assert.deepEqual(Object.keys(signer),['public_key','sign']);
  assert.match(signer.public_key,/^[a-f0-9]{64}$/);
  const proof = signer.sign(input);
  assert.deepEqual(Object.keys(proof),['payload','signature']);
  const raw = Buffer.from(proof.payload,'base64url');
  const sig = Buffer.from(proof.signature,'base64url');
  assert.equal(raw.toString('base64url'),proof.payload);
  assert.equal(sig.toString('base64url'),proof.signature);
  assert.equal(sig.length,64);
  const data = JSON.parse(raw);
  assert.deepEqual(data,{...input,public_key:signer.public_key});
  const key = createPublicKey({format:'jwk',key:{
    kty:'OKP',crv:'Ed25519',x:Buffer.from(data.public_key,'hex').toString('base64url')
  }});
  const valid = bytes => verify(null,bytes,key,sig);
  assert.ok(valid(Buffer.concat([domain,raw])));
  assert.equal(valid(raw),false);
  for (const change of [{installation:'lode-b'},{action:'continue'},{request_id:randomUUID()},
    {executor_id:'other'},{version:8},{params:{}},{public_key:createSigner().public_key}]) {
    const changed = Buffer.from(JSON.stringify({...data,...change}));
    assert.equal(valid(Buffer.concat([domain,changed])),false);
  }
});

test('an existing private KeyObject preserves identity without exporting its private bytes',() => {
  const {privateKey,publicKey} = generateKeyPairSync('ed25519');
  const signer = signerFromKey(privateKey);
  const proof = signer.sign(input);
  assert.ok(verify(null,Buffer.concat([domain,Buffer.from(proof.payload,'base64url')]),
    publicKey,Buffer.from(proof.signature,'base64url')));
  assert.equal(signerFromKey(privateKey).public_key,signer.public_key);
  for (const other of [null,publicKey,generateKeyPairSync('x25519').privateKey]) {
    assert.throws(() => signerFromKey(other),TypeError);
  }
});

test('refuse ambiguous values and enforce payload size and nesting at the source',() => {
  const {sign} = createSigner();
  const nested = n => Array.from({length:n}).reduce(v => [v],0);
  const cyclic = {};
  cyclic.self = cyclic;
  for (const value of [undefined,NaN,Infinity,-0,1.1,Number.MAX_SAFE_INTEGER+1,1n,
    '\0','\ud800',new Date(),Buffer.from('abc'),()=>1,Symbol(),[,1],cyclic,nested(16),
    {[Symbol()]:1},{toJSON(){return 1;}},{get x(){throw new Error('getter executed');}}]) {
    assert.throws(() => sign({...input,params:value}),TypeError);
  }
  for (const invalid of [{installation:''},{executor_id:'bad path'},{action:''},{version:0},
    {version:'1'},{version:-1},{public_key:'00'.repeat(32)}]) {
    assert.throws(() => sign({...input,...invalid}),TypeError);
  }
  assert.ok(sign({...input,params:nested(15)}));
  const extra = 16384 - Buffer.from(sign({...input,params:''}).payload,'base64url').length;
  assert.equal(Buffer.from(sign({...input,params:'x'.repeat(extra)}).payload,'base64url').length,16384);
  assert.throws(() => sign({...input,params:'x'.repeat(extra+1)}),TypeError);
});
